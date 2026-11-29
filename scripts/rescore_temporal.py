"""
scripts/rescore_temporal.py
---------------------------
Recompute the stored TemporalScore of every misconfiguration after the
scoring engine was aligned with the official NISTIR 7502 §3.2.2 equation.

The Base Score is untouched: the base equation never changed. Only the
temporal column is rewritten, because the temporal metrics now modify the
Exploitability sub-score instead of scaling the base score.

Usage:
    python -m scripts.rescore_temporal [--db ccss.db] [--dry-run]
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections import Counter

from config_assessment.core.engines.scoring import (
    base_score,
    severity_label,
    temporal_score,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="ccss.db")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    con = sqlite3.connect(args.db)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT id, av, au, ac, c, i, a, gel, grl, base_score, temporal_score "
        "FROM misconfigurations"
    ).fetchall()

    changed = 0
    before = Counter()
    after = Counter()
    updates = []

    for r in rows:
        vec = (r["av"], r["au"], r["ac"], r["c"], r["i"], r["a"])
        bs = base_score(*vec)
        ts = temporal_score(*vec, r["gel"], r["grl"])
        before[severity_label(r["temporal_score"] or 0.0)] += 1
        after[severity_label(ts)] += 1
        if bs != r["base_score"] or ts != r["temporal_score"]:
            changed += 1
            updates.append((bs, ts, r["id"]))

    print(f"rules            : {len(rows)}")
    print(f"rows to rewrite  : {changed}")
    print(f"bands before     : {dict(sorted(before.items()))}")
    print(f"bands after      : {dict(sorted(after.items()))}")

    if args.dry_run:
        print("dry run — nothing written")
        return 0

    con.executemany(
        "UPDATE misconfigurations SET base_score=?, temporal_score=? WHERE id=?",
        updates,
    )
    con.commit()
    print(f"written to {args.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
