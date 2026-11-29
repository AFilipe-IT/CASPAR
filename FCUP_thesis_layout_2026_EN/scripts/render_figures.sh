#!/usr/bin/env bash
#
# Renders every TikZ/pgfplots figure of the dissertation as a standalone image.
#
#   scripts/render_figures.sh            renders all figures
#   scripts/render_figures.sh Cap6/fig_custo Cap1/fig_lacuna   renders only those
#
# Output:
#   Figures/Rendered/<cap>_<name>.pdf      vector, used by the document
#   Figures/Rendered/png/<cap>_<name>.png  600 dpi raster, for slides and posters
#
# Each figure is compiled on its own with the standalone class and the shared
# preamble in scripts/fig_preamble.tex, which reproduces the fonts, colours and
# TikZ libraries of ../preamble.tex so the image is identical to what the
# document used to draw inline.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/Figures/Rendered"
PNG="$OUT/png"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$OUT" "$PNG"

if [ "$#" -gt 0 ]; then
  SOURCES=()
  for a in "$@"; do SOURCES+=("$ROOT/Figures/${a%.tex}.tex"); done
else
  mapfile -t SOURCES < <(find "$ROOT/Figures" -name 'fig_*.tex' | sort)
fi

fail=0
for src in "${SOURCES[@]}"; do
  rel="${src#$ROOT/Figures/}"                 # e.g. Cap6/fig_custo.tex
  cap="$(dirname "$rel")"                     # e.g. Cap6
  base="$(basename "$rel" .tex)"              # e.g. fig_custo
  name="$(echo "$cap" | tr '[:upper:]' '[:lower:]')_$base"

  cat > "$WORK/$name.tex" <<TEX
\\documentclass[border=2pt,11pt]{standalone}
\\input{$ROOT/scripts/fig_preamble}
\\begin{document}%
\\input{$src}\\unskip%
\\end{document}
TEX

  printf '%-34s ' "$name"
  if (cd "$WORK" && xelatex -interaction=nonstopmode -halt-on-error \
        -output-directory="$WORK" "$name.tex" >"$WORK/$name.out" 2>&1); then
    mv "$WORK/$name.pdf" "$OUT/$name.pdf"
    pdftoppm -r 600 -png -singlefile "$OUT/$name.pdf" "$PNG/$name"
    printf 'ok   %s\n' "$(pdfinfo "$OUT/$name.pdf" | awk '/Page size/{print $3"x"$5" pt"}')"
  else
    printf 'FAILED (see %s)\n' "$WORK/$name.out"
    grep -m3 '^!' "$WORK/$name.out" | sed 's/^/    /'
    cp "$WORK/$name.out" "/tmp/$name.log" 2>/dev/null
    fail=1
  fi
done

exit $fail
