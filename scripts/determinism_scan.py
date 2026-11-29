"""
scripts/determinism_scan.py
---------------------------
QI3, assessment phase: show that repeating an assessment yields byte-identical
findings, and that it does so across two different database *files* holding the
same knowledge but different scan histories.

The digest is taken over what the assessment produces -- global score, severity,
the ordered findings with their base and temporal scores, and the detected
chains -- and deliberately not over the whole JSON report, which carries a fresh
scan_id and timestamp on every run by design.

Usage:
    python -m scripts.determinism_scan [--runs 10] [--db ccss.db] [--alt-db ...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

from config_assessment.core.db.database import Database
from config_assessment.core.runtime import scan as run_scan
from cli._discovery import _discover_plugins

FIXTURES = [
    "test_target/pod_vulnerable.yaml",
    "test_target/mysql_demo/my.cnf",
    "test_target/Dockerfile.vulnerable",
    "test_target/httpd.conf",
    "test_target/azure_storage_vulnerable.tf",
    "test_target/ssh_demo/sshd_config",
    "test_target/nginx.conf",
    "test_target/ubuntu_demo/sysctl.conf",
    "test_target/redis_demo/redis.conf",
    "test_target/tomcat_demo/tomcat.conf",
]


def digest(result) -> str:
    """Stable digest of the assessment outcome only."""
    payload = {
        "global_score": result.global_temporal_score,
        "severity": result.severity,
        "findings": sorted(
            (i.directive, i.bad_value, i.base_score, i.temporal_score)
            for i in result.issues
        ),
        "chains": sorted(
            (c.chain_id, c.amplified_score) for c in (result.chains or [])
        ),
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--db", default="ccss.db")
    ap.add_argument("--alt-db", default=None,
                    help="second database file with the same knowledge")
    args = ap.parse_args()

    _discover_plugins()

    dbs = [args.db] + ([args.alt_db] if args.alt_db else [])
    seen: dict[str, set[str]] = defaultdict(set)
    scores: dict[str, set[float]] = defaultdict(set)
    total = 0

    for db in dbs:
        per_db = args.runs // len(dbs) if len(dbs) > 1 else args.runs
        for fixture in FIXTURES:
            if not Path(fixture).exists():
                continue
            for _ in range(per_db):
                with Database(db) as handle:
                    result = run_scan(fixture, handle)
                seen[fixture].add(digest(result))
                scores[fixture].add(result.global_temporal_score)
                total += 1

    print(f"database files          : {len(dbs)}")
    print(f"configurations assessed : {len(seen)}")
    print(f"runs per configuration  : {total // max(len(seen), 1)}")
    print(f"total runs              : {total}")
    print()
    print(f"{'fixture':<44}{'digests':>8}{'scores':>8}  score")
    worst = 1
    for fixture in seen:
        d, s = len(seen[fixture]), len(scores[fixture])
        worst = max(worst, d, s)
        print(f"{fixture:<44}{d:>8}{s:>8}  {sorted(scores[fixture])[0]}")
    print()
    print(f"distinct digests per configuration : {worst}")
    return 0 if worst == 1 else 1


if __name__ == "__main__":
    sys.exit(main())
