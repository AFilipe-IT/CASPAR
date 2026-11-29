"""Render library for the CASPAR silent demo video (1920x1080, light theme)."""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 1920, 1080
BG      = (239, 237, 231)
PANEL   = (251, 250, 247)
INK     = (31, 29, 26)
MUTED   = (110, 105, 98)
LINE    = (214, 210, 200)
ORANGE  = (176, 106, 32)
BLUE    = (47, 111, 168)
GREEN   = (46, 125, 79)
RED     = (179, 58, 50)
TINT_O  = (247, 237, 224)
TINT_B  = (233, 240, 247)
TINT_G  = (232, 242, 235)

FD = "/usr/share/fonts/truetype/dejavu"
def f(name, size): return ImageFont.truetype(os.path.join(FD, name), size)
MONO   = lambda s: f("DejaVuSansMono.ttf", s)
MONOB  = lambda s: f("DejaVuSansMono-Bold.ttf", s)
SANS   = lambda s: f("DejaVuSans.ttf", s)
SANSB  = lambda s: f("DejaVuSans-Bold.ttf", s)

SCENES = {
 1: ("THE SYSTEM",            "CASPAR  ·  CLI · REST API · Dashboard"),
 2: ("THE ARCHITECTURE",      "Build: 44.5 s / control   ·   Runtime: 14–158 ms"),
 3: ("CONFIGURATION ASSESSMENT", "Configuration → Findings"),
 4: ("CONTEXTUAL SCORING",    "Contextual severity · CCSS · Attack chains"),
 5: ("DETECT → FIX → RE-SCAN","Vulnerable → Hardened"),
 6: ("REPORTS AND INTERFACES","One assessment · Multiple outputs"),
 7: ("REPRODUCIBILITY",       "100 executions · 1 digest per configuration"),
 8: ("EXTERNAL VALIDATION",   "20/20  ·  96/96  ·  29/30"),
}

def base(scene):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    title, caption = SCENES[scene]
    d.rectangle([0, 0, W, 104], fill=PANEL)
    d.line([0, 104, W, 104], fill=LINE, width=2)
    d.text((64, 30), f"{scene:02d}", font=MONOB(30), fill=ORANGE)
    d.text((116, 28), title, font=SANSB(30), fill=INK)
    d.text((116, 66), caption, font=SANS(21), fill=MUTED)
    d.text((W - 64, 40), "sha256:83b3ee01f415  ·  CVM", font=SANS(20), fill=MUTED, anchor="ra")
    for i in range(1, 9):
        x = W - 64 - (8 - i) * 22
        col = ORANGE if i == scene else LINE
        d.rectangle([x - 14, 78, x, 82], fill=col)
    return im, d

def panel(d, box, radius=16, fill=PANEL, outline=LINE):
    d.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=2)

def term(scene, cmd, lines, highlight=None, note=None, size=22, top=170):
    """Terminal panel with real captured output. highlight = list of (i0, i1, colour)."""
    im, d = base(scene)
    x0, y0, x1 = 90, top, W - 90
    lh = int(size * 1.36)
    n = len(lines)
    y1 = y0 + 78 + n * lh + 26
    y1 = min(y1, H - (150 if note else 60))
    panel(d, [x0, y0, x1, y1])
    d.rounded_rectangle([x0, y0, x1, y0 + 56], radius=16, fill=(244, 242, 237))
    d.rectangle([x0, y0 + 40, x1, y0 + 56], fill=(244, 242, 237))
    d.line([x0, y0 + 56, x1, y0 + 56], fill=LINE, width=2)
    for i, c in enumerate([(224, 120, 110), (230, 196, 120), (150, 200, 150)]):
        d.ellipse([x0 + 22 + i * 24, y0 + 21, x0 + 34 + i * 24, y0 + 33], fill=c)
    d.text((x0 + 108, y0 + 16), cmd, font=MONOB(21), fill=INK)
    ty = y0 + 78
    for (a, b, col) in (highlight or []):
        tint = {ORANGE: TINT_O, BLUE: TINT_B, GREEN: TINT_G}.get(col, TINT_O)
        d.rectangle([x0 + 14, ty + a * lh - 6, x1 - 14, ty + (b + 1) * lh - 4], fill=tint)
        d.rectangle([x0 + 14, ty + a * lh - 6, x0 + 20, ty + (b + 1) * lh - 4], fill=col)
    hi = set()
    for (a, b, _) in (highlight or []):
        hi.update(range(a, b + 1))
    for i, ln in enumerate(lines):
        y = ty + i * lh
        if y > y1 - lh: break
        s = ln.rstrip("\n")
        strip = s.strip()
        bold = strip.isupper() and len(strip) > 3 and not strip.startswith(("│", "┌", "└", "─"))
        col = INK
        if bold: col = MUTED
        if "CRITICAL" in s and "│" not in s: col = RED
        d.text((x0 + 34, y), s, font=(MONOB(size) if (bold or i in hi) else MONO(size)), fill=col)
    if note:
        d.text((x0 + 6, y1 + 26), note, font=SANS(23), fill=MUTED)
    return im

def shot_image(scene, path, caption=None, crop=None, maxw=1480, maxh=760):
    im, d = base(scene)
    pic = Image.open(path).convert("RGB")
    if crop: pic = pic.crop(crop)
    r = min(maxw / pic.width, maxh / pic.height)
    pic = pic.resize((int(pic.width * r), int(pic.height * r)), Image.LANCZOS)
    px, py = (W - pic.width) // 2, 180
    d.rounded_rectangle([px - 10, py - 10, px + pic.width + 10, py + pic.height + 10],
                        radius=14, fill=PANEL, outline=LINE, width=2)
    im.paste(pic, (px, py))
    if caption:
        d2 = ImageDraw.Draw(im)
        d2.text((W // 2, py + pic.height + 42), caption, font=SANS(25), fill=MUTED, anchor="ma")
    return im

def tile(d, box, label, value, sub, colour, vsize=92):
    panel(d, box, radius=18)
    x0, y0, x1, y1 = box
    d.rectangle([x0, y0 + 2, x0 + 8, y1 - 2], fill=colour)
    d.text((x0 + 44, y0 + 34), label, font=SANSB(23), fill=MUTED)
    d.text((x0 + 44, y0 + 74), value, font=MONOB(vsize), fill=colour)
    d.text((x0 + 44, y0 + 84 + vsize), sub, font=SANS(23), fill=MUTED)

def card(scene, headline, tiles=None, foot=None, body=None):
    im, d = base(scene)
    d.text((W // 2, 184), headline, font=SANSB(44), fill=INK, anchor="ma")
    if tiles:
        n = len(tiles)
        gap = 48
        tw = 760 if n <= 2 else 500
        mw = n * tw + gap * (n - 1)
        x = (W - mw) // 2
        for (label, value, sub, colour) in tiles:
            tile(d, [x, 300, x + tw, 620], label, value, sub, colour)
            x += tw + gap
    if body:
        y = 680 if tiles else 300
        for ln, fnt, col in body:
            d.text((W // 2, y), ln, font=fnt, fill=col, anchor="ma")
            y += int(fnt.size * 1.7)
    if foot:
        d.text((W // 2, H - 96), foot, font=SANS(23), fill=MUTED, anchor="ma")
    return im
