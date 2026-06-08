"""
Claroty XIoT Report — TIER 3 (Medium Confidence)
Semi-annual OT/IoT vulnerability trends: CVE counts per vendor, patch times.
Collection: try known URL → fall back to data/reports/claroty*.pdf
Update frequency: twice a year.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, fetch_pdf, get_last_run, set_last_run

SOURCE          = "Claroty_Report"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORT_NAME     = "claroty"

KNOWN_URLS = [
    "https://claroty.com/resources/research/2023-state-of-xiot-security-report",
]


def _fetch_and_store():
    print("\n── Claroty XIoT Report ──")
    stored = 0
    for url in KNOWN_URLS:
        text, src_url = fetch_pdf(REPORT_NAME, try_url=url)
        if not text:
            continue
        store_document(
            paper_id="claroty_xiot_report_2023",
            title="Claroty XIoT Security Report 2023",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=text[:500],
            source_url=src_url or url
        )
        print("  ✅ Stored Claroty XIoT Report")
        stored += 1
    if stored == 0:
        print("  ℹ️  Place Claroty PDF(s) in data/reports/ to ingest manually.")
    set_last_run(SOURCE, stored)
    return stored


def _should_update():
    last = get_last_run(SOURCE)
    if not last:
        return True
    return datetime.now(timezone.utc) - datetime.fromisoformat(last) > timedelta(days=150)


def init():
    _fetch_and_store()

def update():
    if _should_update():
        _fetch_and_store()
    else:
        print("\n── Claroty Report — skipped (updated < 150 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Claroty report collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
