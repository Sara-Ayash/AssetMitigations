"""
EPSS Enrichment Collector — TIER 1 (High Confidence)
Downloads daily EPSS scores and writes epss_score + epss_percentile
back to the SQLite papers table for every CVE already stored.
This is pure enrichment — it does NOT create new ChromaDB chunks.
Update frequency: daily.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import gzip
import argparse
import requests
from io import BytesIO
from AssetMitigations.collectors.core import conn, cursor, set_last_run

SOURCE   = "EPSS"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
HEADERS  = {"User-Agent": "CIARA-Collector/1.0"}


def _enrich():
    print("\n── EPSS ENRICHMENT ──")
    r = requests.get(EPSS_URL, headers=HEADERS, timeout=60)
    if not r.ok:
        print(f"  ❌ HTTP {r.status_code}")
        return 0

    with gzip.open(BytesIO(r.content), "rt") as f:
        lines = f.readlines()

    # Skip comment lines (#...) and header
    data_lines = [l.strip() for l in lines if l.strip() and not l.startswith("#")]
    if data_lines and data_lines[0].startswith("cve"):
        data_lines = data_lines[1:]  # skip header row

    scores = {}
    for line in data_lines:
        parts = line.split(",")
        if len(parts) >= 3:
            scores[parts[0].upper()] = (float(parts[1]), float(parts[2]))

    print(f"  Loaded {len(scores):,} EPSS scores")

    # Update only CVEs already in our DB
    cursor.execute("SELECT paper_id FROM papers WHERE paper_id LIKE 'CVE-%'")
    cve_rows = cursor.fetchall()
    updated  = 0
    for (paper_id,) in cve_rows:
        if paper_id.upper() in scores:
            score, pct = scores[paper_id.upper()]
            cursor.execute("""
                UPDATE papers SET epss_score = ?, epss_percentile = ?
                WHERE paper_id = ?
            """, (score, pct, paper_id))
            updated += 1

    conn.commit()
    set_last_run(SOURCE, updated)
    print(f"  ✅ EPSS enriched {updated} CVEs")
    return updated


def init():
    _enrich()

def update():
    _enrich()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="EPSS enrichment collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
