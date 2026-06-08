"""
Forescout Report — TIER 3 (Medium Confidence)
Annual report on riskiest OT devices and protocols in OT networks.
Contains: device type risk rankings, open port statistics, segmentation recommendations.
Collection: try known URL → fall back to data/reports/forescout*.pdf
Update frequency: annually.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, fetch_pdf, get_last_run, set_last_run

SOURCE          = "Forescout_Report"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORT_NAME     = "forescout"

KNOWN_URLS = [
    "https://www.forescout.com/resources/riskiest-connected-devices-report-2023/",
    "https://www.forescout.com/resources/ot-ics-risk-report/",
]


def _fetch_and_store():
    print("\n── Forescout Report ──")
    stored = 0
    for i, url in enumerate(KNOWN_URLS):
        text, src_url = fetch_pdf(REPORT_NAME, try_url=url)
        if not text:
            continue
        store_document(
            paper_id=f"forescout_report_{i}",
            title=f"Forescout OT/ICS Risk Report {2023 - i}",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=text[:500],
            source_url=src_url or url
        )
        print("  ✅ Stored Forescout Report")
        stored += 1
    if stored == 0:
        print("  ℹ️  Place Forescout PDF(s) in data/reports/ to ingest manually.")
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
        print("\n── Forescout Report — skipped (updated < 300 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Forescout report collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
