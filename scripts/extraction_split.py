#!/usr/bin/env python3
"""
extraction_split.py
-------------------
Mede a repartição do trabalho de extracção semântica sobre um referencial:
quantas secções são resolvidas pelas heurísticas determinísticas e quantas
exigem o modelo de linguagem.

Produz os valores citados no Capítulo 4 (Figura da extracção híbrida).
Não usa rede nem modelo: só as heurísticas de benchmark_extractor.py.

Uso:
    python3 scripts/extraction_split.py [caminho_do_pdf]
"""

from __future__ import annotations

import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config_assessment.build.benchmark_extractor import (  # noqa: E402
    classify_section,
    try_extract_entry,
)
from config_assessment.build.rag import BenchmarkIndex  # noqa: E402

DEFAULT_PDF = (
    "config_assessment/plugins/apache_httpd/"
    "CIS_Apache_HTTP_Server_2.4_Benchmark_V2.3.0.pdf"
)

# Métodos que resolvem a secção sem invocar o modelo. Só o padrão P1+P2
# devolve confidence="high", que é a condição que extract_all() usa para
# aceitar o resultado da heurística directamente.
PATTERN_METHODS = {"P1+P2"}
# A heurística de ausência reconhece a secção deterministicamente, mas
# devolve confidence="medium": a candidata é na mesma confirmada pelo modelo.
ABSENCE_METHODS = {"P3-enabled"}


def main(pdf_path: str) -> int:
    index = BenchmarkIndex(pdf_path)
    total = len(index.sections)

    methods: collections.Counter = collections.Counter()
    pertinent = 0
    procedure = 0

    for section in index.sections:
        if classify_section(section) == "procedure":
            procedure += 1
            continue
        pertinent += 1
        methods[try_extract_entry(section).method] += 1

    pattern = sum(v for k, v in methods.items() if k in PATTERN_METHODS)
    absence = sum(v for k, v in methods.items() if k in ABSENCE_METHODS)
    model = pertinent - pattern - absence

    def pct(n: int) -> str:
        return f"{100 * n / pertinent:.1f}%" if pertinent else "n/a"

    print(f"referencial: {pdf_path}")
    print(f"secções analisadas:        {total}")
    print(f"  de procedimento (fora):  {procedure}")
    print(f"  pertinentes (universo):  {pertinent}")
    print()
    print(f"heurística de padrão:      {pattern:3d}  ({pct(pattern)})")
    print(f"heurística de ausência:    {absence:3d}  ({pct(absence)})")
    print(f"exigem modelo:             {model:3d}  ({pct(model)})")
    print()
    print("detalhe por método:")
    for method, count in sorted(methods.items(), key=lambda kv: -kv[1]):
        print(f"  {method:18s} {count:3d}  ({pct(count)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PDF))
