"""
Vendor RSS Feed Collector — TIER 1 (High Confidence)
Monitors security advisory RSS feeds from major ICS vendors.
Stores summary text only (no full-page fetch).
Update frequency: daily.
Vendors: Siemens, Schneider Electric, Rockwell Automation, Honeywell, ABB.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
from AssetMitigations.collectors.core import fetch_rss_feed, set_last_run

SOURCE_TYPE     = "official"
CONFIDENCE_TIER = "TIER_1_HIGH"

VENDOR_FEEDS = [
    {
        "source": "Siemens_CERT",
        "rss":    "https://cert-portal.siemens.com/productcert/rss/news.atom",
    },
    {
        "source": "Schneider_CISA",
        "rss":    "https://www.se.com/us/en/work/support/cybersecurity/security-notifications.jsp/rss",
    },
    {
        "source": "Rockwell_Advisory",
        "rss":    "https://www.rockwellautomation.com/en-us/support/advisory.html/rss",
    },
    {
        "source": "Honeywell_Advisory",
        "rss":    "https://www.honeywell.com/content/honeywellbt/us/en/support/product-security.html/rss",
    },
    {
        "source": "ABB_Advisory",
        "rss":    "https://search.abb.com/library/Download.aspx?Action=Launch&DocumentID=9AKK107680A7762&LanguageCode=en&DocumentPartId=&Action=Launch/rss",
    },
]


def _run(mode: str):
    label = "INIT" if mode == "init" else "UPDATE"
    print(f"\n── VENDOR RSS {label} ──")
    total = 0
    for v in VENDOR_FEEDS:
        count = fetch_rss_feed(
            rss_url=v["rss"],
            source=v["source"],
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            fetch_limit=50
        )
        total += count
        if count == 0:
            print(f"  ⚠️  {v['source']}: no entries (RSS URL may need updating)")
    set_last_run("VENDOR_RSS", total)
    print(f"  ✅ Vendor RSS — {total} total advisories stored")


def init():
    _run("init")

def update():
    _run("update")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vendor RSS collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
