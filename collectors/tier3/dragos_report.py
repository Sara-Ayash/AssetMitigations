"""
Dragos Year in Review — TIER 3 (Medium Confidence)
Annual OT threat landscape report from the world's leading OT security company.
Contains: real attack data, threat group activity, mitigation effectiveness.
Collection: try known URL → fall back to data/reports/dragos*.pdf
Update frequency: annually (Q1).
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, fetch_pdf, get_last_run, set_last_run

SOURCE          = "Dragos_Report"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORT_NAME     = "dragos"

# Dragos requires registration; URL may work for direct PDF links from press releases
KNOWN_URLS = [
    "https://hub.dragos.com/hubfs/Year-In-Review/2023/Dragos-Year-In-Review-Report-2023.pdf",
    "https://hub.dragos.com/hubfs/Year-In-Review/2022/Dragos-Year-In-Review-2022.pdf",
]


def _fetch_and_store():
    print("\n── Dragos Year in Review ──")
    stored = 0
    for url in KNOWN_URLS:
        year = url.split("Year-In-Review/")[1].split("/")[0] if "Year-In-Review/" in url else "unknown"
        text, src_url = fetch_pdf(REPORT_NAME, try_url=url)
        if not text:
            continue
        paper_id = f"dragos_report_{year}"
        store_document(
            paper_id=paper_id,
            title=f"Dragos Year in Review {year}",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=text[:500],
            source_url=src_url or url
        )
        print(f"  ✅ Stored Dragos YIR {year}")
        stored += 1
    if stored == 0:
        print(f"  ℹ️  Place Dragos PDF(s) in data/reports/ to ingest manually.")
    set_last_run(SOURCE, stored)
    return stored


def _should_update():
    last = get_last_run(SOURCE)
    if not last:
        return True
    return datetime.now(timezone.utc) - datetime.fromisoformat(last) > timedelta(days=300)


def init():
    _fetch_and_store()

def update():
    if _should_update():
        _fetch_and_store()
    else:
        print("\n── Dragos Report — skipped (updated < 300 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Dragos report collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
