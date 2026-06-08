"""
Mandiant IR Reports — TIER 3 (Medium Confidence)
Public reports on specific investigated OT incidents.
Contains: CVEs exploited, attack timeline, techniques, what stopped the attacker.
Collection: scrape public reports page weekly for new entries.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from bs4 import BeautifulSoup
from AssetMitigations.collectors.core import store_document, clean_text, set_last_run

SOURCE          = "Mandiant_IR"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORTS_URL     = "https://www.mandiant.com/resources/reports"
HEADERS         = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
}
ICS_KEYWORDS    = ["ot", "ics", "scada", "industrial", "plc", "operational technology",
                   "critical infrastructure", "energy", "utilities", "manufacturing"]


def _scrape_reports(limit: int = 30):
    """Scrape Mandiant public reports page and return list of (title, url, summary)."""
    reports = []
    try:
        r = requests.get(REPORTS_URL, headers=HEADERS, timeout=20)
        if not r.ok:
            print(f"  ⚠️  HTTP {r.status_code}")
            return reports
        soup  = BeautifulSoup(r.text, "html.parser")
        cards = soup.find_all("a", href=True)
        seen  = set()
        for a in cards:
            href = a.get("href", "")
            if "/resources/reports/" not in href or href in seen:
                continue
            seen.add(href)
            title   = a.get_text(separator=" ", strip=True)
            summary = ""
            parent  = a.find_parent(["div", "article", "li"])
            if parent:
                p_tags  = parent.find_all("p")
                summary = " ".join(p.get_text(strip=True) for p in p_tags)
            full_url = href if href.startswith("http") else f"https://www.mandiant.com{href}"
            reports.append({"title": title, "url": full_url, "summary": summary})
            if len(reports) >= limit:
                break
    except Exception as e:
        print(f"  ⚠️  Scrape failed: {e}")
    return reports


def _is_ics_relevant(title: str, summary: str) -> bool:
    combined = (title + " " + summary).lower()
    return any(kw in combined for kw in ICS_KEYWORDS)


def _run(fetch_limit: int):
    print("\n── Mandiant IR Reports ──")
    reports = _scrape_reports(fetch_limit)
    stored  = 0
    for rep in reports:
        title   = rep["title"]
        url     = rep["url"]
        summary = rep["summary"]
        if not title or not _is_ics_relevant(title, summary):
            continue
        paper_id = f"mandiant_{abs(hash(url))}"
        text     = f"{title}\n\n{summary}" if summary else title
        print(f"  {title[:70]}...")
        store_document(
            paper_id=paper_id,
            title=title,
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=summary[:300] if summary else title,
            source_url=url
        )
        stored += 1
        time.sleep(0.5)
    set_last_run(SOURCE, stored)
    print(f"  ✅ Mandiant IR — {stored} reports stored")
    return stored


def init():
    _run(fetch_limit=50)

def update():
    _run(fetch_limit=20)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mandiant IR collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
