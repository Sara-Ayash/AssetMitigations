"""
SANS ICS Blog — TIER 4 (Low-Medium Confidence)
Professional articles by OT security practitioners in the field.
Not just researchers — practitioners share what works in real deployments.
Update frequency: several times a week.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from AssetMitigations.collectors.core import fetch_rss_feed, set_last_run

SOURCE          = "SANS_ICS"
SOURCE_TYPE     = "blog"
CONFIDENCE_TIER = "TIER_4_LOW_MEDIUM"
RSS_URLS = [
    "https://isc.sans.edu/rssfeed_full.xml",
    "https://www.sans.org/blog/feed/",
]
ICS_KEYWORDS = ["ics", "scada", "ot ", "industrial", "plc", "modbus", "dnp3",
                "operational technology", "siemens", "rockwell", "schneider"]


def _run():
    print(f"\n── {SOURCE} ──")
    stored = 0
    for url in RSS_URLS:
        stored += fetch_rss_feed(url, SOURCE, SOURCE_TYPE, CONFIDENCE_TIER, fetch_limit=30)
    set_last_run(SOURCE, stored)


def init():
    _run()

def update():
    _run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SANS ICS blog collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
