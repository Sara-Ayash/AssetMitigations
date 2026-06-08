"""
CISA KEV Collector — TIER 1 (High Confidence)
Downloads the full CISA Known Exploited Vulnerabilities catalog.
Each entry has a government-written "Required Action" — direct mitigation text.
init/update: Both download the full catalog; upsert handles dedup.
Update frequency: weekly (CISA publishes updates ~2x/week).
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import argparse
import requests
from AssetMitigations.collectors.core import store_document, set_last_run

SOURCE          = "CISA_KEV"
SOURCE_TYPE     = "official"
CONFIDENCE_TIER = "TIER_1_HIGH"
KEV_URL         = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}


def _fetch_and_store():
    print("\n── CISA KEV ──")
    r = requests.get(KEV_URL, headers=HEADERS, timeout=30)
    if not r.ok:
        print(f"  ❌ HTTP {r.status_code}")
        return 0
    vulns  = r.json().get("vulnerabilities", [])
    stored = 0
    for v in vulns:
        cve_id = v.get("cveID", "unknown")
        text   = (
            f"CVE: {cve_id}\n"
            f"Vendor: {v.get('vendorProject', '')}\n"
            f"Product: {v.get('product', '')}\n"
            f"Description: {v.get('shortDescription', '')}\n"
            f"Required Action: {v.get('requiredAction', '')}\n"
            f"Due Date: {v.get('dueDate', '')}\n"
            f"Date Added: {v.get('dateAdded', '')}"
        )
        store_document(
            paper_id=f"cisa_kev_{cve_id}",
            title=f"CISA KEV — {cve_id}: {v.get('vulnerabilityName', '')}",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=v.get("shortDescription", "")[:300],
            source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        )
        stored += 1
    set_last_run(SOURCE, stored)
    print(f"  ✅ CISA KEV — {stored} entries stored")
    return stored


def init():
    _fetch_and_store()

def update():
    _fetch_and_store()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CISA KEV collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
