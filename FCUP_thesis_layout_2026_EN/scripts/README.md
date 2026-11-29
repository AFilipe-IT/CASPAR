# Scripts

## render_figures.sh

Renders every TikZ/pgfplots figure as a standalone image into
`Figures/Rendered/` (PDF for the document, 300 dpi PNG under `png/`).

    scripts/render_figures.sh                    # all 35 figures
    scripts/render_figures.sh Cap6/fig_custo     # just one

Uses `fig_preamble.tex`, which mirrors the fonts, colours, TikZ libraries and
text shorthands of `../preamble.tex` so that a figure compiled on its own is
identical to the one the document used to draw inline. Run it after editing any
file under `Figures/Cap*/` or `Figures/ApB/` — the document reads the images,
not the drawing code. See `Figures/Rendered/README.md`.

## check_references.py

    1) Open the check_references.py file
    2) In line 52 put the paths to the folders inside which you have your .tex files, i.e. Appendices and Chapters
    3) Run the script
