"""
MITRE D3FEND Collector — TIER 1 (High Confidence)
Pulls defensive techniques from MITRE's D3FEND knowledge graph.
Each technique includes: name, description, how it counters specific
attack techniques, and implementation guidance.
Update frequency: monthly.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
import requests
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run

SOURCE          = "MITRE_D3FEND"
SOURCE_TYPE     = "official"
CONFIDENCE_TIER = "TIER_1_HIGH"
HEADERS         = {"User-Agent": "CIARA-Collector/1.0", "Accept": "application/json"}

D3FEND_TECHNIQUES_URL = "https://d3fend.mitre.org/api/technique/d3f:DefensiveTechnique.json"
D3FEND_DETAIL_URL     = "https://d3fend.mitre.org/api/technique/{id}.json"


def _should_update():
    last = get_last_run(SOURCE)
    if not last:
        return True
    return datetime.now(timezone.utc) - datetime.fromisoformat(last) > timedelta(days=28)


def _fetch_techniques():
    r = requests.get(D3FEND_TECHNIQUES_URL, headers=HEADERS, timeout=30)
    if not r.ok:
        print(f"  ❌ HTTP {r.status_code}")
        return []
    data = r.json()
    # Response: {"techniques": [{"d3fend-id": "D3-xxx", "name": "...", ...}]}
    return data.get("techniques", [])


def _fetch_detail(d3fend_id: str) -> dict:
    url = D3FEND_DETAIL_URL.format(id=d3fend_id.replace(":", "_"))
    try:
        r = requests.get(url, headers=HEADERS, timeout=15)
        if r.ok:
            return r.json()
    except Exception:
        pass
    return {}


def _fetch_and_store():
    print("\n── MITRE D3FEND ──")
    techniques = _fetch_techniques()
    if not techniques:
        print("  ⚠️  No techniques returned")
        return 0

    stored = 0
    for tech in techniques:
        d3id  = tech.get("d3fend-id", "")
        name  = tech.get("label", tech.get("name", ""))
        desc  = tech.get("definition", tech.get("description", ""))

        # Try to get richer detail
        detail       = _fetch_detail(d3id)
        offenses     = detail.get("off-tech", [])
        off_names    = ", ".join(o.get("label", "") for o in offenses if o.get("label"))
        how_it_works = detail.get("how-it-works", "")
        consider     = detail.get("considerations", "")

        text = (
            f"D3FEND Technique: {d3id} — {name}\n"
            f"Description: {desc}\n"
            f"Counters: {off_names}\n"
            f"How it works: {how_it_works}\n"
            f"Considerations: {consider}"
        )
        paper_id = f"d3fend_{d3id.replace(':', '_').replace('-', '_')}"
        store_document(
            paper_id=paper_id,
            title=f"D3FEND {d3id}: {name}",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=desc[:300],
            source_url=f"https://d3fend.mitre.org/technique/{d3id}/"
        )
        stored += 1

    set_last_run(SOURCE, stored)
    print(f"  ✅ D3FEND — {stored} techniques stored")
    return stored


def init():
    _fetch_and_store()

def update():
    if _should_update():
        _fetch_and_store()
    else:
        print("\n── MITRE D3FEND — skipped (updated < 28 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="D3FEND collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
