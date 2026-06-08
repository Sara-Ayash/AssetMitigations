"""
Nozomi OT/IoT Report — TIER 3 (Medium Confidence)
Semi-annual report from real customer network telemetry.
Contains: malware families, attack patterns, vendor vulnerability statistics.
Collection: try known URL → fall back to data/reports/nozomi*.pdf
Update frequency: twice a year.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, fetch_pdf, get_last_run, set_last_run

SOURCE          = "Nozomi_Report"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORT_NAME     = "nozomi"

KNOWN_URLS = [
    "https://www.nozominetworks.com/resources/ot-iot-security-report",
]


def _fetch_and_store():
    print("\n── Nozomi OT/IoT Report ──")
    stored = 0
    for url in KNOWN_URLS:
        text, src_url = fetch_pdf(REPORT_NAME, try_url=url)
        if not text:
            continue
        store_document(
            paper_id="nozomi_ot_iot_report_2023",
            title="Nozomi Networks OT/IoT Security Report 2023",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=text[:500],
            source_url=src_url or url
        )
        print("  ✅ Stored Nozomi OT/IoT Report")
        stored += 1
    if stored == 0:
        print("  ℹ️  Place Nozomi PDF(s) in data/reports/ to ingest manually.")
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
        print("\n── Nozomi Report — skipped (updated < 150 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Nozomi report collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
