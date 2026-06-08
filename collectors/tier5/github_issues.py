"""
GitHub Issues Collector — TIER 5 (Low Confidence)
Issues and discussions from known OT security tool repositories.
Developers and researchers share real device behavior and edge cases.
Repositories: Claroty, Nozomi open source tools, Scapy ICS, OpenPLC.
Update frequency: weekly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from AssetMitigations.collectors.core import store_document, set_last_run

SOURCE          = "GitHub_Issues"
SOURCE_TYPE     = "community"
CONFIDENCE_TIER = "TIER_5_LOW"
API_URL         = "https://api.github.com/repos/{owner}/{repo}/issues"
HEADERS         = {
    "User-Agent":  "CIARA-Collector/1.0",
    "Accept":      "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
SECURITY_KW     = ["vulnerability", "cve", "security", "exploit", "firmware",
                   "patch", "bypass", "injection", "authentication", "disclosure"]

REPOS = [
    {"owner": "secdev",        "repo": "scapy",          "topic": "ICS protocol library"},
    {"owner": "OpenPLC",       "repo": "OpenPLC_Runtime", "topic": "OpenPLC security"},
    {"owner": "thom-s",        "repo": "nmap-ics",        "topic": "ICS scanning"},
    {"owner": "digitalbond",   "repo": "ics-forensics-tools", "topic": "ICS forensics"},
]


def _fetch_issues(owner: str, repo: str, limit: int):
    issues = []
    page   = 1
    while len(issues) < limit:
        r = requests.get(
            API_URL.format(owner=owner, repo=repo),
            headers=HEADERS,
            params={"state": "all", "per_page": min(100, limit), "page": page},
            timeout=20
        )
        if r.status_code == 404:
            print(f"  ⚠️  {owner}/{repo} not found")
            break
        if not r.ok:
            print(f"  ⚠️  {owner}/{repo} HTTP {r.status_code}")
            break
        batch = r.json()
        if not batch:
            break
        issues.extend(batch)
        page += 1
        if len(batch) < 100:
            break
        time.sleep(0.5)
    return issues[:limit]


def _is_relevant(title: str, body: str) -> bool:
    combined = (title + " " + (body or "")).lower()
    return any(kw in combined for kw in SECURITY_KW)


def _run(issue_limit: int):
    print("\n── GitHub Issues ──")
    stored = 0
    for repo_cfg in REPOS:
        owner = repo_cfg["owner"]
        repo  = repo_cfg["repo"]
        topic = repo_cfg["topic"]
        print(f"  Fetching {owner}/{repo}...")
        issues = _fetch_issues(owner, repo, issue_limit)

        for issue in issues:
            title = issue.get("title", "")
            body  = issue.get("body", "") or ""
            if not _is_relevant(title, body):
                continue
            issue_id  = issue.get("number", 0)
            url       = issue.get("html_url", "")
            full_text = f"Repository: {owner}/{repo} ({topic})\n\nIssue #{issue_id}: {title}\n\n{body}"

            print(f"  [{owner}/{repo}] #{issue_id}: {title[:60]}...")
            store_document(
                paper_id=f"github_{owner}_{repo}_{issue_id}",
                title=f"GitHub Issue: {owner}/{repo} #{issue_id}: {title}",
                source=SOURCE,
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=full_text,
                abstract=body[:300] if body else title,
                source_url=url
            )
            stored += 1

        time.sleep(1)

    set_last_run(SOURCE, stored)
    print(f"  ✅ GitHub Issues — {stored} issues stored")


def init():
    _run(issue_limit=100)

def update():
    _run(issue_limit=25)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GitHub Issues collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
