"""
NVD Collector — TIER 1 (High Confidence)
init:   Full bulk load of all CVEs, paginated (2 000 per page).
update: Daily incremental via lastModStartDate.
Env:    NVD_API_KEY  (free at nvd.nist.gov/developers/request-an-api-key)
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import time
import argparse
import requests
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import store_document, flush_batch, get_last_run, set_last_run

SOURCE          = "NVD"
SOURCE_TYPE     = "official"
CONFIDENCE_TIER = "TIER_1_HIGH"
API_URL         = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY         = os.getenv("NVD_API_KEY", "")
PAGE_SIZE       = 2000
RATE_SLEEP      = 0.6 if API_KEY else 6.0   # 50 req/30s with key, 5 req/30s without


def _headers():
    h = {"User-Agent": "CIARA-Collector/1.0"}
    if API_KEY:
        h["apiKey"] = API_KEY
    return h


def _fetch_page(params: dict):
    for attempt in range(3):
        try:
            r = requests.get(API_URL, headers=_headers(), params=params, timeout=30)
            if r.status_code == 429:
                wait = 35 if API_KEY else 65
                print(f"  ⚠️  Rate limited — sleeping {wait}s")
                time.sleep(wait)
                continue
            if not r.ok:
                print(f"  ⚠️  HTTP {r.status_code}: {r.text[:200]}")
                return None
            return r.json()
        except Exception as e:
            print(f"  ⚠️  Attempt {attempt + 1} failed: {e}")
            time.sleep(5)
    return None


def _process_cve(item: dict):
    cve    = item["cve"]
    cve_id = cve["id"]
    desc   = next((d["value"] for d in cve.get("descriptions", [])
                   if d.get("lang") == "en"), "")
    cvss   = (cve.get("metrics", {})
                 .get("cvssMetricV31", [{}])[0]
                 .get("cvssData", {})
                 .get("baseScore", "N/A"))
    cwe    = next((w["description"][0]["value"]
                   for w in cve.get("weaknesses", [])
                   if w.get("description")), "")
    cpes   = [c.get("criteria", "")
              for m in cve.get("configurations", [])
              for n in m.get("nodes", [])
              for c in n.get("cpeMatch", [])]

    text = (f"CVE: {cve_id}\nCVSS: {cvss}\nCWE: {cwe}\n"
            f"Description: {desc}\nAffected: {'; '.join(cpes[:10])}")

    store_document(
        paper_id=cve_id,
        title=f"NVD — {cve_id}",
        source=SOURCE,
        source_type=SOURCE_TYPE,
        confidence_tier=CONFIDENCE_TIER,
        text=text,
        abstract=desc,
        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    )


def _paginate(params: dict):
    """Yield all CVE items across paginated NVD responses."""
    start_idx = 0
    total     = None
    while True:
        params["startIndex"]       = start_idx
        params["resultsPerPage"]   = PAGE_SIZE
        data = _fetch_page(params)
        if not data:
            break
        if total is None:
            total = data.get("totalResults", 0)
            print(f"  Total CVEs: {total:,}")
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            break
        yield from vulns
        start_idx += PAGE_SIZE
        if start_idx >= total:
            break
        time.sleep(RATE_SLEEP)


def init():
    print("\n── NVD INIT (full bulk load) ──")
    stored = 0
    for item in _paginate({}):
        try:
            _process_cve(item)
            stored += 1
        except Exception as e:
            print(f"  ⚠️  {e}")
        if stored % 5000 == 0 and stored:
            print(f"  … {stored:,} CVEs processed")
    flush_batch()  # write any remaining chunks
    set_last_run(SOURCE, stored)
    print(f"\n  ✅ NVD init complete — {stored:,} CVEs stored")


def update():
    print("\n── NVD UPDATE (incremental) ──")
    last  = get_last_run(SOURCE)
    since = (datetime.fromisoformat(last)
             if last else datetime.now(timezone.utc) - timedelta(days=1))
    fmt   = "%Y-%m-%dT%H:%M:%S.000"
    params = {
        "lastModStartDate": since.strftime(fmt),
        "lastModEndDate":   datetime.now(timezone.utc).strftime(fmt),
    }
    print(f"  Since: {since.strftime(fmt)}")
    stored = 0
    for item in _paginate(params):
        try:
            _process_cve(item)
            stored += 1
        except Exception as e:
            print(f"  ⚠️  {e}")
    flush_batch()
    set_last_run(SOURCE, stored)
    print(f"  ✅ NVD update — {stored} CVEs updated")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NVD collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
