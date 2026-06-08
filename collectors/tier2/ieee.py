"""
IEEE Xplore Collector — TIER 2 (Medium-High Confidence)
World's largest academic library. Most authoritative but paywalled.
Free API key (200 req/day): https://developer.ieee.org/
Stores abstract always; full text only if open access.
For each paywalled paper found, also checks CORE for an open-access version.
Env: IEEE_API_KEY
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run

SOURCE          = "IEEE"
SOURCE_TYPE     = "academic"
CONFIDENCE_TIER = "TIER_2_MEDIUM_HIGH"
API_URL         = "https://ieeexploreapi.ieee.org/api/v1/search/articles"
CORE_URL        = "https://api.core.ac.uk/v3/search/works"
API_KEY         = os.getenv("IEEE_API_KEY", "")
CORE_KEY        = os.getenv("CORE_API_KEY", "")
PAGE_SIZE       = 25  # IEEE max per request
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}

QUERIES = [
    "ICS industrial control system security",
    "SCADA cybersecurity vulnerability",
    "operational technology OT security",
    "PLC programmable logic controller security",
    "industrial network intrusion detection",
]


def _ieee_search(query: str, max_records: int, start_record: int = 1):
    if not API_KEY:
        print("  ⚠️  IEEE_API_KEY not set — skipping")
        return {}
    params = {
        "apikey":       API_KEY,
        "querytext":    query,
        "max_records":  PAGE_SIZE,
        "start_record": start_record,
        "sort_order":   "desc",
        "sort_field":   "publication_year",
    }
    r = requests.get(API_URL, headers=HEADERS, params=params, timeout=30)
    if r.status_code == 401:
        print("  ❌ IEEE_API_KEY invalid")
        return {}
    if not r.ok:
        print(f"  ⚠️  IEEE HTTP {r.status_code}")
        return {}
    return r.json()


def _core_fulltext(title: str) -> str:
    if not CORE_KEY:
        return ""
    try:
        r = requests.get(CORE_URL,
                         headers={"Authorization": f"Bearer {CORE_KEY}"},
                         params={"q": f'title:"{title}"', "limit": 1},
                         timeout=15)
        if r.ok:
            results = r.json().get("results", [])
            if results:
                return results[0].get("fullText", "") or ""
    except Exception:
        pass
    return ""


def _store_papers(articles, seen: set):
    stored = 0
    for a in articles:
        doi = a.get("doi", "") or ""
        pid = doi.replace("/", "_") if doi else str(abs(hash(a.get("title", ""))))
        if pid in seen:
            continue
        seen.add(pid)

        title    = a.get("title", "")
        abstract = a.get("abstract", "") or ""
        pdf_link = a.get("pdf_url", "") or ""
        html_url = a.get("html_url", "") or a.get("article_url", "")
        year     = a.get("publication_year", "")
        is_oa    = a.get("access_type", "") == "OPEN_ACCESS"

        # Prefer full text if open access; otherwise try CORE
        fulltext = ""
        if is_oa and html_url:
            fulltext = _core_fulltext(title)
        text = fulltext if fulltext else abstract
        if not text.strip():
            continue

        print(f"  {title[:70]}... ({year}){' [OA]' if is_oa else ''}")
        store_document(
            paper_id=f"ieee_{pid}",
            title=title,
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=abstract[:300],
            pdf_url=pdf_link,
            source_url=html_url
        )
        stored += 1
    return stored


def init():
    print("\n── IEEE INIT ──")
    seen   = set()
    stored = 0
    for q in QUERIES:
        data    = _ieee_search(q, PAGE_SIZE)
        stored += _store_papers(data.get("articles", []), seen)
        time.sleep(2)
    set_last_run(SOURCE, stored)
    print(f"  ✅ IEEE init — {stored} papers stored")


def update():
    print("\n── IEEE UPDATE ──")
    last  = get_last_run(SOURCE)
    since = (datetime.fromisoformat(last).year
             if last else datetime.now(timezone.utc).year)
    seen   = set()
    stored = 0
    for q in QUERIES:
        data    = _ieee_search(q, PAGE_SIZE)
        articles = [a for a in data.get("articles", [])
                    if int(a.get("publication_year", 0) or 0) >= since]
        stored += _store_papers(articles, seen)
        time.sleep(2)
    set_last_run(SOURCE, stored)
    print(f"  ✅ IEEE update — {stored} new papers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IEEE Xplore collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
