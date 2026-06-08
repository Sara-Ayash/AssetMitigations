"""
Vendor Forums Collector — TIER 5 (Low Confidence)
Official vendor user communities: Siemens, Rockwell, Schneider.
Practitioners share device-specific issues, firmware behavior,
and workarounds after applying patches.
Collection: weekly scrape of security-related threads.
Filtered by CVE mentions and patch keywords.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import re
import time
import argparse
import requests
from bs4 import BeautifulSoup
from AssetMitigations.collectors.core import store_document, clean_text, set_last_run

SOURCE          = "Vendor_Forums"
SOURCE_TYPE     = "community"
CONFIDENCE_TIER = "TIER_5_LOW"
HEADERS         = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}

SECURITY_KW = ["cve", "vulnerability", "patch", "firmware", "update", "security",
               "exploit", "advisory", "workaround", "mitigation"]

FORUMS = [
    {
        "vendor":    "Siemens",
        "url":       "https://support.industry.siemens.com/tf/ww/en/threads/",
        "search":    "security vulnerability CVE firmware",
        "selectors": {"thread": "div.thread-item, article.topic", "title": "h2,h3", "body": "div.body,p"},
    },
    {
        "vendor":    "Rockwell",
        "url":       "https://rockwellautomation.custhelp.com/app/answers/list",
        "search":    "security advisory CVE patch firmware",
        "selectors": {"thread": "div.answer-list-item", "title": "h3,h2", "body": "div.content,p"},
    },
    {
        "vendor":    "Schneider",
        "url":       "https://community.se.com/t5/Industrial-Automation/ct-p/industrial-automation",
        "search":    "CVE security firmware patch",
        "selectors": {"thread": "li.message-list-item, div.lia-message-view-message-view-messages", "title": "h2,h3", "body": "div.lia-message-body"},
    },
]


def _scrape_forum(cfg: dict, limit: int):
    vendor    = cfg["vendor"]
    url       = cfg["url"]
    sel       = cfg["selectors"]
    entries   = []

    try:
        r = requests.get(url, headers=HEADERS, params={"q": cfg["search"]}, timeout=20)
        if not r.ok:
            print(f"  ⚠️  {vendor} forum HTTP {r.status_code}")
            return entries

        soup    = BeautifulSoup(r.text, "html.parser")
        threads = soup.select(sel["thread"])

        for thread in threads[:limit]:
            title_el = thread.select_one(sel["title"])
            body_el  = thread.select_one(sel["body"])
            link_el  = thread.find("a", href=True)

            title = title_el.get_text(strip=True) if title_el else ""
            body  = clean_text(body_el.get_text(separator=" ") if body_el else "")
            href  = link_el.get("href", "") if link_el else ""
            link  = href if href.startswith("http") else f"{url.rstrip('/')}/{href.lstrip('/')}"

            combined = (title + " " + body).lower()
            if not any(kw in combined for kw in SECURITY_KW):
                continue
            if title:
                entries.append({"vendor": vendor, "title": title, "body": body, "url": link})

    except Exception as e:
        print(f"  ⚠️  {vendor} forum scrape failed: {e}")

    return entries


def _run(limit: int):
    print("\n── Vendor Forums ──")
    stored = 0

    for forum in FORUMS:
        vendor  = forum["vendor"]
        entries = _scrape_forum(forum, limit)
        for e in entries:
            text     = f"{e['title']}\n\n{e['body']}" if e["body"] else e["title"]
            paper_id = f"forum_{vendor.lower()}_{abs(hash(e['url']))}"
            print(f"  [{vendor}] {e['title'][:70]}...")
            store_document(
                paper_id=paper_id,
                title=f"{vendor} Forum: {e['title']}",
                source=f"{SOURCE}_{vendor}",
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=text,
                abstract=e["body"][:300] if e["body"] else e["title"],
                source_url=e["url"]
            )
            stored += 1
        time.sleep(2)

    set_last_run(SOURCE, stored)
    print(f"  ✅ Vendor Forums — {stored} threads stored")


def init():
    _run(limit=50)

def update():
    _run(limit=20)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vendor forums collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
