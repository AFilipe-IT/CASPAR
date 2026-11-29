import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from PIL import Image, ImageDraw
from vlib import *

S = os.path.dirname(os.path.abspath(__file__))
CAP, SH = f"{S}/cap", f"{S}/shots"
OUT = f"{S}/frames"; os.makedirs(OUT, exist_ok=True)
shots = []   # (PIL image, seconds)

def load(n): return [l.rstrip("\n") for l in open(f"{CAP}/{n}.txt", encoding="utf-8").read().split("\n")]
def win(lines, a, b): return lines[a-1:b]
def add(im, secs): shots.append((im, secs))

A = load("about"); T = load("targets"); NG = load("scan_nginx_unc")
HT = load("scan_httpd"); HV = load("scan_httpd_verbose"); HC = load("scan_httpd_chains")
MY = load("scan_mysql"); MH = load("scan_mysql_hard"); DET = load("determinism")

# ── 1. THE SYSTEM ────────────────────────────────────────────────────────────
add(card(1, "Configuration Vulnerability Meter", body=[
    ("CASPAR", MONOB(84), ORANGE),
    ("Reference implementation of a CVM", SANS(34), INK),
    ("", SANS(20), INK),
    ("A silent demonstration — every figure on screen is", SANS(26), MUTED),
    ("reproduced from the evaluation in Chapter 6.", SANS(26), MUTED)]), 3.5)
add(term(1, "$ caspar about", win(A, 1, 19)), 7.0)
add(term(1, "$ caspar targets", win(T, 1, 16),
         note="Twelve target technologies — each derived from a published CIS Benchmark or DISA STIG."), 9.5)

# ── 2. THE ARCHITECTURE ──────────────────────────────────────────────────────
add(card(2, "Build once. Assess deterministically.", tiles=[
    ("BUILD TIME", "44.5 s", "median per control  ·  30.4–63.5 s", ORANGE)],
    foot="Knowledge construction · model-assisted · runs once, offline"), 9.0)
add(card(2, "Build once. Assess deterministically.", tiles=[
    ("BUILD TIME", "44.5 s", "median per control  ·  30.4–63.5 s", ORANGE),
    ("RUNTIME", "14–158 ms", "median range  ·  always < 200 ms", BLUE)],
    foot="Knowledge construction runs once, offline.  Assessment runs on every scan."), 11.0)
add(card(2, "Build once. Assess deterministically.", tiles=[
    ("BUILD TIME", "44.5 s", "median per control  ·  30.4–63.5 s", ORANGE),
    ("RUNTIME", "14–158 ms", "median range  ·  always < 200 ms", BLUE)],
    body=[("No language model. No network access. Same input, same score.", SANSB(30), INK)],
    foot="Ch. 6 — Performance of the two-phase architecture"), 10.0)

# ── 3. CONFIGURATION ASSESSMENT ──────────────────────────────────────────────
add(term(3, "$ caspar scan test_target/nginx.conf", []), 2.0)
add(term(3, "$ caspar scan test_target/nginx.conf", win(NG, 1, 27)), 11.0)
add(term(3, "$ caspar scan test_target/nginx.conf", win(NG, 28, 48),
         highlight=[(11, 11, ORANGE)]), 12.0)
add(term(3, "$ caspar scan test_target/nginx.conf", win(NG, 50, 54),
         highlight=[(2, 2, ORANGE)],
         note="Findings that compound are reported as attack chains — separately from the score."), 8.0)
add(term(3, "$ caspar scan test_target/nginx.conf", win(NG, 56, 65)), 8.0)
add(term(3, "$ caspar scan test_target/nginx.conf --show-uncovered", win(NG, 67, 77),
         highlight=[(2, 4, BLUE)],
         note="Coverage gaps are part of the output: what the knowledge base does not cover is stated, not hidden."), 14.0)

# ── 4. CONTEXTUAL SCORING ────────────────────────────────────────────────────
hl = [i for i, l in enumerate(win(HT, 1, 27)) if "Highest finding" in l]
add(term(4, "$ caspar scan test_target/httpd.conf", win(HT, 1, 27),
         highlight=[(hl[0], hl[0], ORANGE)] if hl else None,
         note="Global score = worst individual finding.  The 10.0 chain does not raise it."), 12.0)
add(term(4, "$ caspar scan test_target/httpd.conf", win(HV, 37, 48)), 8.0)
add(term(4, "$ caspar scan test_target/httpd.conf --verbose", win(HV, 74, 96),
         highlight=[(5, 5, ORANGE)],
         note="Base score → temporal score, adjusted by exploit and remediation evidence (GEL · GRL)."), 13.0)
add(term(4, "$ caspar scan test_target/httpd.conf --show-chains", win(HC, 74, 90),
         highlight=[(2, 3, RED)]), 12.0)

# ── 5. DETECT → FIX → RE-SCAN ────────────────────────────────────────────────
add(term(5, "$ caspar scan test_target/mysql_demo/my.cnf", win(MY, 1, 27)), 9.0)
add(term(5, "$ caspar scan test_target/mysql_hardened_demo/my.cnf", win(MH, 1, 29),
         highlight=[(26, 26, GREEN)]), 9.0)
add(card(5, "The same configuration, remediated", tiles=[
    ("BEFORE REMEDIATION", "9.4", "mysql · 13 findings · CRITICAL", RED),
    ("AFTER REMEDIATION", "0.0", "mysql · no issues detected", GREEN)],
    foot="Same directives, compliant values — measured, not asserted."), 13.0)

def pairs_card():
    im, d = base(5)
    d.text((W // 2, 170), "Ten evaluation pairs — vulnerable vs hardened",
           font=SANSB(40), fill=INK, anchor="ma")
    rows = [("kubernetes", "10.0"), ("mysql", "9.4"), ("dockerfile", "9.0"),
            ("apache-httpd", "8.5"), ("azure-iac", "8.5"), ("ssh", "8.5"),
            ("nginx", "7.5"), ("ubuntu", "5.8"), ("redis", "5.0"), ("tomcat", "5.0")]
    x0, y0, cw, rh = 360, 250, 1200, 62
    panel(d, [x0 - 30, y0 - 20, x0 + cw + 30, y0 + 11 * rh + 20])
    d.text((x0 + 20, y0 + 8), "TARGET", font=SANSB(22), fill=MUTED)
    d.text((x0 + 700, y0 + 8), "VULNERABLE", font=SANSB(22), fill=MUTED, anchor="ma")
    d.text((x0 + 1020, y0 + 8), "HARDENED", font=SANSB(22), fill=MUTED, anchor="ma")
    d.line([x0, y0 + 46, x0 + cw, y0 + 46], fill=LINE, width=2)
    for i, (t, v) in enumerate(rows):
        y = y0 + 60 + i * rh
        d.text((x0 + 20, y + 10), t, font=MONO(26), fill=INK)
        d.text((x0 + 700, y + 6), v, font=MONOB(30), fill=(RED if float(v) >= 7 else ORANGE), anchor="ma")
        d.text((x0 + 1020, y + 6), "0.0", font=MONOB(30), fill=GREEN, anchor="ma")
    d.text((W // 2, H - 86), "Every vulnerable configuration scores 5.0–10.0.  Every hardened counterpart scores 0.0.",
           font=SANS(25), fill=MUTED, anchor="ma")
    return im
add(pairs_card(), 14.0)

# ── 6. REPORTS AND INTERFACES ────────────────────────────────────────────────
add(shot_image(6, f"{SH}/report.png", caption="HTML report — caspar scan --report -f html"), 8.0)
add(shot_image(6, f"{SH}/dashboard.png", caption="Interactive dashboard — the same assessment, -f dashboard"), 10.0)
add(term(6, "$ head ccss_httpd.sarif", load("sarif")[:20],
         note="SARIF — the standard format consumed by code-scanning platforms."), 7.0)
add(shot_image(6, f"{SH}/swagger.png", caption="REST API — caspar serve, OpenAPI at /docs"), 5.0)
add(shot_image(6, f"{SH}/console.png", crop=(800, 200, 3200, 1800),
               caption="Web console — same assessment core as the CLI"), 5.0)

# ── 7. REPRODUCIBILITY ───────────────────────────────────────────────────────
foot = [l for l in NG if "reproducible:" in l][0]
add(term(7, "$ caspar scan test_target/nginx.conf | tail -2",
         ["", foot.strip(), "", "$ caspar scan test_target/nginx.conf | tail -2", "", foot.strip()],
         highlight=[(1, 1, BLUE), (5, 5, BLUE)],
         note="Every report carries the tool version and a SHA-256 digest of the knowledge base used."), 10.0)
add(term(7, "$ python -m scripts.determinism_scan --runs 10 --db ccss.db --alt-db ccss_alt.db", []), 2.0)
add(term(7, "$ python -m scripts.determinism_scan --runs 10 --db ccss.db --alt-db ccss_alt.db",
         win(DET, 1, 17), highlight=[(3, 3, ORANGE)]), 18.0)
add(term(7, "$ python -m scripts.determinism_scan --runs 10 --db ccss.db --alt-db ccss_alt.db",
         win(DET, 1, 17), highlight=[(3, 3, ORANGE), (16, 16, GREEN)],
         note="Ten configurations × ten executions × two database files — one distinct digest each."), 10.0)

# ── 8. EXTERNAL VALIDATION ───────────────────────────────────────────────────
add(card(8, "Fidelity against an independent reference", tiles=[
    ("BASE SCORE", "20/20", "inside the expected DISA band", GREEN),
    ("TEMPORAL SCORE", "17/20", "15% mismatch · criterion ≤ 20%", BLUE)],
    body=[("All matched controls are DISA CAT II — the experiment shows agreement,", SANS(26), MUTED),
          ("not the ability to discriminate between severity categories.", SANS(26), MUTED)],
    foot="Ch. 6 — Fidelity of the assigned scores (NIST CCE / DISA reference)"), 9.0)
add(card(8, "Detection on the evaluation corpus", tiles=[
    ("DETECTED", "96/96", "expected misconfigurations", GREEN),
    ("FALSE POSITIVES", "0", "on the hardened counterparts", GREEN)],
    body=[("A correctness check of the implemented rules on a corpus built to exercise them —", SANS(26), MUTED),
          ("not an estimate of detection performance on arbitrary configurations.", SANS(26), MUTED)],
    foot="Ch. 6 — Detection capability"), 9.0)
add(card(8, "Positioning against Trivy", tiles=[
    ("DOCKERFILE", "4 / 4", "CASPAR findings also found by Trivy", BLUE),
    ("TERRAFORM", "5", "findings in common · Trivy 12, CASPAR 9", ORANGE)],
    body=[("Neither tool is a superset of the other. The comparison exposed a coverage gap", SANS(26), MUTED),
          ("in CASPAR: one control retained under a single attribute name.", SANS(26), MUTED)],
    foot="Ch. 6 — Positioning against existing tools"), 8.0)
add(card(8, "", body=[
    ("Configuration Vulnerability Meter", SANSB(44), INK),
    ("", SANS(16), INK),
    ("CASPAR  ·  knowledge base sha256:83b3ee01f415", MONO(28), MUTED),
    ("514 rules  ·  32 attack chains  ·  12 target technologies", MONO(28), MUTED)]), 4.0)

# ── encode ───────────────────────────────────────────────────────────────────
FADE_N, FADE_D = 6, 0.07
lines_out, idx = [], 0
prev = None
scene_of = []
for im, secs in shots:
    scene_of.append(im)
def write(im, secs):
    global idx
    p = f"{OUT}/f{idx:04d}.png"; im.save(p); idx += 1
    lines_out.append((p, secs))
prev_scene = None
for i, (im, secs) in enumerate(shots):
    write(im, secs)
for i in range(len(shots) - 1):
    pass
with open(f"{S}/list.txt", "w") as fh:
    for p, secs in lines_out:
        fh.write(f"file '{p}'\nduration {secs}\n")
    fh.write(f"file '{lines_out[-1][0]}'\n")
print(f"{len(lines_out)} shots, {sum(s for _, s in lines_out):.1f} s total")
