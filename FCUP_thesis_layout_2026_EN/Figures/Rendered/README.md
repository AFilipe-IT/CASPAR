# Figures/Rendered

Every figure of the dissertation, as an image file.

## What is here

| Files | Origin | Regenerable |
|---|---|---|
| `apb_fig_*.pdf`, `cap*_fig_*.pdf` (35) | rendered from the TikZ/pgfplots sources in `Figures/Cap*/` and `Figures/ApB/` | yes |
| `png/*.png` (35) | the same 35 figures rasterised at 300 dpi, for slides and posters | yes |
| `cap5_cli_*.png`, `cap5_web_*.png`, `cap5_html_*.png` (8) | screenshots of the CLI, the web console and the HTML report | **no — source material** |

The document loads the PDFs (vector, so they stay sharp at any zoom and at print
resolution). The PNGs under `png/` are not used by the document.

## Regenerating

```sh
scripts/render_figures.sh                    # all 35
scripts/render_figures.sh Cap6/fig_custo     # just one
```

Each figure is compiled on its own with the `standalone` class and the shared
preamble `scripts/fig_preamble.tex`, which reproduces the fonts (Arial via
`fontspec`), the colour definitions, the TikZ libraries and the `\caspar`,
`\cvm` and `\code` shorthands of `preamble.tex`. The image is therefore
identical to what the document used to draw inline.

The drawing code is still the `.tex` file under `Figures/Cap*/`: to change a
figure, edit it there and re-run the script. Do not edit anything in this
folder by hand — except the eight screenshots, which have no source to
regenerate them from.

## Naming

`<chapter>_<figure>` — `cap4_fig_camadas.pdf` is `Figures/Cap4/fig_camadas.tex`.
The prefix is needed because two chapters use the same figure names
(`fig_cadeias` and `fig_extraccao` exist in both `Cap4/` and `Cap5/`).
