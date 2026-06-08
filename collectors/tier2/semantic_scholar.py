"""
Semantic Scholar Collector — TIER 2 (Medium-High Confidence)
Academic search engine by Allen AI. Covers IEEE, ACM, arXiv and more.
Free unlimited API. Stores abstract + tldr summary.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run

SOURCE          = "SemanticScholar"
SOURCE_TYPE     = "academic"
CONFIDENCE_TIER = "TIER_2_MEDIUM_HIGH"
API_URL         = "https://api.semanticscholar.org/graph/v1/paper/search"
PAGE_SIZE       = 100
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}

QUERIES = [
    "ICS OT security mitigation",
    "SCADA vulnerability defense",
    "industrial control system cyber attack",
    "PLC security firmware patch",
    "operational technology network segmentation",
]

FIELDS = "paperId,title,abstract,year,citationCount,tldr,externalIds,openAccessPdf"


def _search(query: str, limit: int, year_from: int = None):
    params = {"query": query, "limit": limit, "fields": FIELDS}
    if year_from:
        params["year"] = f"{year_from}-"
    results = []
    offset  = 0
    while len(results) < limit:
        params["offset"] = offset
        r = requests.get(API_URL, headers=HEADERS, params=params, timeout=30)
        if r.status_code == 429:
            time.sleep(10)
            continue
        if not r.ok:
            break
        data  = r.json()
        batch = data.get("data", [])
        if not batch:
            break
        results.extend(batch)
        offset += len(batch)
        if offset >= data.get("total", 0):
            break
        time.sleep(1)
    return results


def _store_papers(papers, seen: set):
    stored = 0
    for p in papers:
        pid = p.get("paperId", "")
        if pid in seen or not pid:
            continue
        seen.add(pid)
        title    = p.get("title", "")
        abstract = p.get("abstract", "") or ""
        tldr     = (p.get("tldr") or {}).get("text", "")
        text     = f"{abstract}\n\nTL;DR: {tldr}" if tldr else abstract
        if not text.strip():
            continue
        pdf_url  = (p.get("openAccessPdf") or {}).get("url", "")
        doi      = (p.get("externalIds") or {}).get("DOI", "")
        cit      = p.get("citationCount", 0)
        url      = f"https://www.semanticscholar.org/paper/{pid}"

        print(f"  {title[:70]}... (citations: {cit})")
        store_document(
            paper_id=f"ss_{pid}",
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
    print("\n── Semantic Scholar INIT ──")
    seen   = set()
    stored = 0
    for q in QUERIES:
        papers  = _search(q, PAGE_SIZE, year_from=2019)
        stored += _store_papers(papers, seen)
        time.sleep(2)
    set_last_run(SOURCE, stored)
    print(f"  ✅ Semantic Scholar init — {stored} papers stored")


def update():
    print("\n── Semantic Scholar UPDATE ──")
    last      = get_last_run(SOURCE)
    year_from = (datetime.fromisoformat(last).year
                 if last else datetime.now(timezone.utc).year)
    seen   = set()
    stored = 0
    for q in QUERIES:
        papers  = _search(q, 50, year_from=year_from)
        stored += _store_papers(papers, seen)
        time.sleep(2)
    set_last_run(SOURCE, stored)
    print(f"  ✅ Semantic Scholar update — {stored} new papers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Semantic Scholar collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
