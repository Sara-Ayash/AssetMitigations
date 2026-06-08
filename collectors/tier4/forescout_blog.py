"""
Forescout Research Labs Blog — TIER 4 (Low-Medium Confidence)
Research blog covering vulnerability discoveries, protocol analysis,
and attack simulation results in OT/IoT environments.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from AssetMitigations.collectors.core import fetch_rss_feed, set_last_run

SOURCE          = "Forescout_Blog"
SOURCE_TYPE     = "blog"
CONFIDENCE_TIER = "TIER_4_LOW_MEDIUM"
RSS_URLS = [
    "https://www.forescout.com/research-labs/feed/",
    "https://www.forescout.com/feed/",
]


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
    parser = argparse.ArgumentParser(description="Forescout blog collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
