"""
Stack Exchange ICS Security — TIER 5 (Low Confidence)
Structured Q&A from practitioners on specific OT security problems.
Uses the Stack Exchange API (no key needed for read-only, 300 req/day limit).
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from AssetMitigations.collectors.core import store_document, clean_text, set_last_run

SOURCE          = "StackExchange_ICS"
SOURCE_TYPE     = "community"
CONFIDENCE_TIER = "TIER_5_LOW"
API_BASE        = "https://api.stackexchange.com/2.3"
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}

SEARCHES = [
    {"site": "security",  "tagged": "ics",  "intitle": ""},
    {"site": "security",  "tagged": "scada","intitle": ""},
    {"site": "security",  "tagged": "",     "intitle": "industrial control system"},
    {"site": "security",  "tagged": "",     "intitle": "OT security"},
]
MIN_SCORE = 3


def _search_questions(site: str, tagged: str, intitle: str, limit: int):
    params = {
        "site":     site,
        "order":    "desc",
        "sort":     "votes",
        "filter":   "withbody",
        "pagesize": min(limit, 100),
    }
    if tagged:
        params["tagged"] = tagged
    if intitle:
        params["intitle"] = intitle
    r = requests.get(f"{API_BASE}/questions", headers=HEADERS, params=params, timeout=20)
    if r.status_code == 429:
        print("  ⚠️  Stack Exchange rate limited, sleeping 10s")
        time.sleep(10)
        return []
    if not r.ok:
        print(f"  ⚠️  HTTP {r.status_code}")
        return []
    return r.json().get("items", [])


def _fetch_answers(site: str, question_id: int) -> str:
    params = {"site": site, "order": "desc", "sort": "votes",
              "filter": "withbody", "pagesize": 3}
    try:
        r = requests.get(f"{API_BASE}/questions/{question_id}/answers",
                         headers=HEADERS, params=params, timeout=10)
        if r.ok:
            items = r.json().get("items", [])
            return "\n---\n".join(
                clean_text(a.get("body", ""))
                for a in items if a.get("score", 0) >= MIN_SCORE
            )
    except Exception:
        pass
    return ""


def _run(q_limit: int):
    print("\n── Stack Exchange ICS Security ──")
    seen   = set()
    stored = 0

    for search in SEARCHES:
        questions = _search_questions(
            search["site"], search["tagged"], search["intitle"], q_limit
        )
        for q in questions:
            qid   = q.get("question_id", 0)
            if qid in seen:
                continue
            score = q.get("score", 0)
            if score < MIN_SCORE:
                continue
            seen.add(qid)

            title   = q.get("title", "")
            body    = clean_text(q.get("body", ""))
            link    = q.get("link", "")
            tags    = ", ".join(q.get("tags", []))
            answers = _fetch_answers(search["site"], qid)

            full_text = (f"Q: {title}\nTags: {tags}\n\n{body}"
                         + (f"\n\nAnswers:\n{answers}" if answers else ""))

            print(f"  [{score}↑] {title[:70]}...")
            store_document(
                paper_id=f"se_{search['site']}_{qid}",
                title=f"SE: {title}",
                source=SOURCE,
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=full_text,
                abstract=body[:300],
                source_url=link
            )
            stored += 1
            time.sleep(0.3)

        time.sleep(2)

    set_last_run(SOURCE, stored)
    print(f"  ✅ Stack Exchange — {stored} Q&As stored")


def init():
    _run(q_limit=100)

def update():
    _run(q_limit=25)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stack Exchange ICS collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
