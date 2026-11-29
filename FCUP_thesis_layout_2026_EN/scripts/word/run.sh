#!/bin/bash
# Gera a versao Word da dissertacao a partir do projecto LaTeX.
#
#   bash scripts/word/run.sh [saida.docx]
#
# Requer pandoc. Se nao existir no sistema:
#   python3 -m venv /tmp/pv && /tmp/pv/bin/pip install pypandoc_binary
#   export PANDOC=/tmp/pv/lib/python3.*/site-packages/pypandoc/files/pandoc
#
# O pipeline nao toca no Template_FCUP_MSc_EN-GB.docx: usa-o apenas como
# --reference-doc (estilos, margens, cabecalhos) e como origem da capa.
set -e
PROJ="$(cd "$(dirname "$0")/../.." && pwd)"
PANDOC="${PANDOC:-pandoc}"
TPL="$(dirname "$PROJ")/Template_FCUP_MSc_EN-GB.docx"
OUT="${1:-$(dirname "$PROJ")/CVM_Dissertation.docx}"
TMP="$(mktemp -d)"

# 1. o main.aux tem de estar actualizado: e dele que saem os numeros de
#    seccao, figura e tabela usados nas referencias cruzadas.
[ -f "$PROJ/main.aux" ] || { echo "falta main.aux: compila o LaTeX primeiro"; exit 1; }

# 2. figuras vectoriais nao entram no Word
mkdir -p "$PROJ/Figures/Rendered/png"
pdftoppm -r 300 -png -singlefile "$PROJ/Figures/Rendered/apb_fig_distribuicao.pdf" \
         "$PROJ/Figures/Rendered/png/apb_fig_distribuicao"

python3 "$PROJ/scripts/word/mkexport.py" "$TMP/export.tex"
cd "$PROJ"
"$PANDOC" -f latex -t docx --reference-doc="$TPL" --toc --toc-depth=3 \
          -o "$TMP/raw.docx" "$TMP/export.tex"
python3 "$PROJ/scripts/word/post.py" "$TMP/raw.docx" "$TPL" "$OUT"
rm -rf "$TMP"
echo "==> $OUT"
