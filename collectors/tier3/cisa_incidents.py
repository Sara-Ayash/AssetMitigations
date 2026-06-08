"""
CISA ICS Advisories — TIER 3 (Medium Confidence)
Official US government analysis of critical infrastructure incidents.
Fetches via ICS advisories RSS feed.
Contains: CVEs, IOCs, attack techniques, official mitigation recommendations.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
import requests
import feedparser
from bs4 import BeautifulSoup
from AssetMitigations.collectors.core import store_document, set_last_run

SOURCE          = "CISA_Incidents"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
RSS_URL         = "https://www.cisa.gov/uscert/ics/advisories/advisories.xml"
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}


def _run(fetch_limit: int):
    print("\n── CISA ICS Advisories ──")
    stored = 0
    try:
        feed = feedparser.parse(RSS_URL)
        for entry in feed.entries[:fetch_limit]:
            title   = entry.get("title", "CISA Advisory")
            link    = entry.get("link", "")
            summary = BeautifulSoup(
                entry.get("summary", ""), "html.parser"
            ).get_text(separator=" ", strip=True)
            content = summary[:4000]
            slug    = link.rstrip("/").split("/")[-1] or str(abs(hash(link)))

            print(f"  {title[:70]}...")
            store_document(
                paper_id=f"cisa_ics_{slug}",
                title=title,
                source=SOURCE,
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=content,
                abstract=content[:300],
                source_url=link
            )
            stored += 1
    except Exception as e:
        print(f"  ❌ CISA Incidents failed: {e}")

    set_last_run(SOURCE, stored)
    print(f"  ✅ CISA Incidents — {stored} advisories stored")
    return stored


def init():
    _run(fetch_limit=200)

def update():
    _run(fetch_limit=30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CISA Incidents collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
