"""
CORE API Collector — TIER 2 (Medium-High Confidence)
200M+ open access papers. Often finds free versions of paywalled IEEE papers.
Requires free API key: https://core.ac.uk/services/api
Env: CORE_API_KEY
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run

SOURCE          = "CORE"
SOURCE_TYPE     = "academic"
CONFIDENCE_TIER = "TIER_2_MEDIUM_HIGH"
API_URL         = "https://api.core.ac.uk/v3/search/works"
API_KEY         = os.getenv("CORE_API_KEY", "")
PAGE_SIZE       = 100
HEADERS         = {"Authorization": f"Bearer {API_KEY}", "User-Agent": "CIARA-Collector/1.0"}

QUERIES = [
    "industrial control system security vulnerability mitigation",
    "SCADA OT cybersecurity defense",
    "PLC firmware vulnerability patch",
    "operational technology network security",
]


def _search(query: str, limit: int, date_from: str = None):
    if not API_KEY:
        print("  ⚠️  CORE_API_KEY not set — skipping")
        return []
    params = {"q": query, "limit": limit, "fulltext": True}
    if date_from:
        params["filters"] = f"yearPublished>={date_from[:4]}"
    r = requests.get(API_URL, headers=HEADERS, params=params, timeout=30)
    if r.status_code == 401:
        print("  ❌ CORE_API_KEY invalid")
        return []
    if not r.ok:
        print(f"  ⚠️  HTTP {r.status_code}")
        return []
    return r.json().get("results", [])


def _store_papers(papers, seen: set):
    stored = 0
    for p in papers:
        pid = str(p.get("id", ""))
        if pid in seen or not pid:
            continue
        seen.add(pid)
        title    = p.get("title", "")
        abstract = p.get("abstract", "") or ""
        fulltext = p.get("fullText", "") or ""
        text     = fulltext if fulltext else abstract
        if not text.strip():
            continue
        pdf_url  = p.get("downloadUrl", "") or ""
        doi      = p.get("doi", "") or ""
        url      = p.get("sourceFulltextUrls", [None])[0] or f"https://core.ac.uk/works/{pid}"

        print(f"  {title[:70]}...")
        store_document(
            paper_id=f"core_{pid}",
            title=title,
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=abstract[:300],
            pdf_url=pdf_url,
            source_url=url
        )
        stored += 1
    return stored


def init():
    print("\n── CORE API INIT ──")
    seen   = set()
    stored = 0
    for q in QUERIES:
        papers  = _search(q, PAGE_SIZE)
        stored += _store_papers(papers, seen)
        time.sleep(1)
    set_last_run(SOURCE, stored)
    print(f"  ✅ CORE init — {stored} papers stored")


def update():
    print("\n── CORE API UPDATE ──")
    last   = get_last_run(SOURCE)
    since  = (last if last
              else (datetime.now(timezone.utc) - timedelta(days=7)).isoformat())
    seen   = set()
    stored = 0
    for q in QUERIES:
        papers  = _search(q, 50, date_from=since)
        stored += _store_papers(papers, seen)
        time.sleep(1)
    set_last_run(SOURCE, stored)
    print(f"  ✅ CORE update — {stored} new papers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CORE API collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
