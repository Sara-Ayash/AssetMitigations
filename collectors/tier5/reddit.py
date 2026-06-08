"""
Reddit Community Collector — TIER 5 (Low Confidence)
Subreddits: r/ICS, r/netsec, r/SCADA
Stores post text + top comments (score > threshold).
Uses PRAW (Python Reddit API Wrapper) for stable access.
Env: REDDIT_CLIENT_ID, REDDIT_CLIENT_SECRET, REDDIT_USER_AGENT
     (create app at reddit.com/prefs/apps — select "script")
Update frequency: daily.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from AssetMitigations.collectors.core import store_document, set_last_run

SOURCE          = "Reddit"
SOURCE_TYPE     = "community"
CONFIDENCE_TIER = "TIER_5_LOW"

CLIENT_ID     = os.getenv("REDDIT_CLIENT_ID", "")
CLIENT_SECRET = os.getenv("REDDIT_CLIENT_SECRET", "")
USER_AGENT    = os.getenv("REDDIT_USER_AGENT", "CIARA-Collector/1.0")

SUBREDDITS    = ["ICS", "netsec", "SCADA"]
SECURITY_KW   = ["vulnerability", "cve", "patch", "exploit", "mitigation",
                 "firmware", "update", "ics", "scada", "ot", "plc", "industrial",
                 "siemens", "rockwell", "schneider", "honeywell"]
MIN_SCORE     = 5
COMMENT_LIMIT = 5


def _get_token() -> str:
    if not CLIENT_ID or not CLIENT_SECRET:
        return ""
    r = requests.post(
        "https://www.reddit.com/api/v1/access_token",
        auth=(CLIENT_ID, CLIENT_SECRET),
        data={"grant_type": "client_credentials"},
        headers={"User-Agent": USER_AGENT},
        timeout=10
    )
    if r.ok:
        return r.json().get("access_token", "")
    return ""


def _fetch_posts(subreddit: str, limit: int, token: str):
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"bearer {token}"
        url = f"https://oauth.reddit.com/r/{subreddit}/new.json?limit={limit}"
    else:
        url = f"https://www.reddit.com/r/{subreddit}/new.json?limit={limit}"
    r = requests.get(url, headers=headers, timeout=15)
    if not r.ok:
        print(f"  ⚠️  r/{subreddit} HTTP {r.status_code}")
        return []
    return r.json().get("data", {}).get("children", [])


def _fetch_top_comments(permalink: str, token: str) -> str:
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"bearer {token}"
        url = f"https://oauth.reddit.com{permalink}.json?limit={COMMENT_LIMIT}&sort=top"
    else:
        url = f"https://www.reddit.com{permalink}.json?limit={COMMENT_LIMIT}&sort=top"
    try:
        r = requests.get(url, headers=headers, timeout=10)
        if not r.ok:
            return ""
        data     = r.json()
        comments = data[1]["data"]["children"] if len(data) > 1 else []
        texts    = []
        for c in comments:
            body  = c["data"].get("body", "")
            score = c["data"].get("score", 0)
            if score >= MIN_SCORE and body and body != "[deleted]":
                texts.append(body)
        return "\n---\n".join(texts)
    except Exception:
        return ""


def _is_relevant(text: str) -> bool:
    t = text.lower()
    return any(kw in t for kw in SECURITY_KW)


def _run(post_limit: int):
    print("\n── Reddit ──")
    token  = _get_token()
    seen   = set()
    stored = 0

    for sub in SUBREDDITS:
        posts = _fetch_posts(sub, post_limit, token)
        for post in posts:
            d       = post["data"]
            post_id = d.get("id", "")
            if post_id in seen:
                continue

            title   = d.get("title", "")
            body    = d.get("selftext", "") or ""
            combined = (title + " " + body)
            if not _is_relevant(combined):
                continue

            seen.add(post_id)
            score     = d.get("score", 0)
            permalink = d.get("permalink", "")
            url       = f"https://reddit.com{permalink}"
            comments  = _fetch_top_comments(permalink, token)
            full_text = f"{title}\n\n{body}\n\nTop comments:\n{comments}".strip()

            print(f"  [r/{sub}] {title[:70]}... (score={score})")
            store_document(
                paper_id=f"reddit_{sub}_{post_id}",
                title=title,
                source=f"{SOURCE}_r{sub}",
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=full_text,
                abstract=body[:300] or title,
                source_url=url
            )
            stored += 1
            time.sleep(0.5)

        time.sleep(2)

    set_last_run(SOURCE, stored)
    print(f"  ✅ Reddit — {stored} posts stored")


def init():
    _run(post_limit=100)

def update():
    _run(post_limit=25)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Reddit collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
