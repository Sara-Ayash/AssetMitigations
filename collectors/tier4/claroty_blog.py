"""
Claroty Blog — TIER 4 (Low-Medium Confidence)
Research blog covering newly discovered OT/ICS vulnerabilities and attack path analysis.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from AssetMitigations.collectors.core import fetch_rss_feed, set_last_run

SOURCE          = "Claroty_Blog"
SOURCE_TYPE     = "blog"
CONFIDENCE_TIER = "TIER_4_LOW_MEDIUM"
RSS_URL         = "https://claroty.com/feed/"


def _run():
    print(f"\n── {SOURCE} ──")
    stored = fetch_rss_feed(RSS_URL, SOURCE, SOURCE_TYPE, CONFIDENCE_TIER, fetch_limit=50)
    set_last_run(SOURCE, stored)


def init():
    _run()

def update():
    _run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Claroty blog collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
