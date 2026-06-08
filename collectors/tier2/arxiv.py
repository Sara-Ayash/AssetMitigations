"""
arXiv Collector — TIER 2 (Medium-High Confidence)
Free academic preprint server. All papers full-text accessible.
Searches cs.CR (security) category with ICS/OT/SCADA/PLC keywords.
Update frequency: daily.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
import urllib.parse
import feedparser
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run

SOURCE          = "arXiv"
SOURCE_TYPE     = "academic"
CONFIDENCE_TIER = "TIER_2_MEDIUM_HIGH"
API_URL         = "http://export.arxiv.org/api/query"
FETCH_LIMIT     = 100

QUERIES = [
    "ICS security mitigation OT vulnerability",
    "SCADA industrial control system cyber attack defense",
    "operational technology cybersecurity PLC",
    "industrial control system firmware vulnerability patch",
    "OT network segmentation security",
]


def _search(query: str, max_results: int, date_from: str = None):
    q = f"all:{urllib.parse.quote(query)}"
    if date_from:
        q += f"+AND+submittedDate:[{date_from}+TO+99991231235959]"
    url = (f"{API_URL}?search_query={q}"
           f"&max_results={max_results}"
           f"&sortBy=submittedDate&sortOrder=descending")
    r = requests.get(url, timeout=30)
    return feedparser.parse(r.text)


def _store_entries(entries, seen: set):
    stored = 0
    for entry in entries:
        arxiv_id = entry.id.split("/abs/")[-1]
        if arxiv_id in seen:
            continue
        seen.add(arxiv_id)
        title    = entry.title.replace("\n", " ").strip()
        abstract = entry.summary.replace("\n", " ").strip()
        pdf_url  = entry.id.replace("/abs/", "/pdf/")
        print(f"  {title[:70]}...")
        store_document(
            paper_id=f"arxiv_{arxiv_id}",
            title=title,
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=abstract,
            abstract=abstract,
            pdf_url=pdf_url,
            source_url=entry.id
        )
        stored += 1
    return stored


def init():
    print("\n── arXiv INIT ──")
    seen   = set()
    stored = 0
    for q in QUERIES:
        feed    = _search(q, FETCH_LIMIT)
        stored += _store_entries(feed.entries, seen)
        time.sleep(3)
    set_last_run(SOURCE, stored)
    print(f"  ✅ arXiv init — {stored} papers stored")


def update():
    print("\n── arXiv UPDATE ──")
    last  = get_last_run(SOURCE)
    since = (datetime.fromisoformat(last)
             if last else datetime.now(timezone.utc) - timedelta(days=7))
    date_from = since.strftime("%Y%m%d%H%M%S")
    seen      = set()
    stored    = 0
    for q in QUERIES:
        feed    = _search(q, 50, date_from)
        stored += _store_entries(feed.entries, seen)
        time.sleep(3)
    set_last_run(SOURCE, stored)
    print(f"  ✅ arXiv update — {stored} new papers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="arXiv collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
