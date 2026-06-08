"""
CrowdStrike Reports — TIER 3 (Medium Confidence)
Intelligence reports on APT groups targeting OT environments.
Contains: APT group name, TTPs, targeted sectors/vendors, mitigations per technique.
Collection: scrape public reports page weekly.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from bs4 import BeautifulSoup
from AssetMitigations.collectors.core import store_document, set_last_run

SOURCE          = "CrowdStrike"
SOURCE_TYPE     = "research"
CONFIDENCE_TIER = "TIER_3_MEDIUM"
REPORTS_URL     = "https://www.crowdstrike.com/resources/reports/"
HEADERS         = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
}
ICS_KEYWORDS    = ["ot", "ics", "scada", "industrial", "critical infrastructure",
                   "energy", "utilities", "adversary", "apt", "threat actor"]


def _scrape_reports(limit: int = 30):
    reports = []
    try:
        r = requests.get(REPORTS_URL, headers=HEADERS, timeout=20)
        if not r.ok:
            print(f"  ⚠️  HTTP {r.status_code}")
            return reports
        soup  = BeautifulSoup(r.text, "html.parser")
        cards = soup.find_all(["article", "div"], class_=lambda c: c and "report" in c.lower())
        if not cards:
            cards = soup.find_all("a", href=lambda h: h and "/resources/reports/" in h)

        seen = set()
        for card in cards[:limit]:
            if card.name == "a":
                href  = card.get("href", "")
                title = card.get_text(strip=True)
                desc  = ""
            else:
                a     = card.find("a", href=True)
                if not a:
                    continue
                href  = a.get("href", "")
                title = a.get_text(strip=True) or card.get_text(separator=" ", strip=True)[:200]
                ps    = card.find_all("p")
                desc  = " ".join(p.get_text(strip=True) for p in ps)

            if not href or href in seen:
                continue
            seen.add(href)
            full_url = href if href.startswith("http") else f"https://www.crowdstrike.com{href}"
            reports.append({"title": title, "url": full_url, "desc": desc})
    except Exception as e:
        print(f"  ⚠️  Scrape failed: {e}")
    return reports


def _is_relevant(title: str, desc: str) -> bool:
    combined = (title + " " + desc).lower()
    return any(kw in combined for kw in ICS_KEYWORDS)


def _run(fetch_limit: int):
    print("\n── CrowdStrike Reports ──")
    reports = _scrape_reports(fetch_limit)
    stored  = 0
    for rep in reports:
        title = rep["title"]
        url   = rep["url"]
        desc  = rep["desc"]
        if not title:
            continue
        text = f"{title}\n\n{desc}" if desc else title
        paper_id = f"crowdstrike_{abs(hash(url))}"
        print(f"  {title[:70]}...")
        store_document(
            paper_id=paper_id,
            title=title,
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=desc[:300] if desc else title,
            source_url=url
        )
        stored += 1
        time.sleep(0.5)
    set_last_run(SOURCE, stored)
    print(f"  ✅ CrowdStrike — {stored} reports stored")
    return stored


def init():
    _run(fetch_limit=50)

def update():
    _run(fetch_limit=20)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CrowdStrike reports collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
