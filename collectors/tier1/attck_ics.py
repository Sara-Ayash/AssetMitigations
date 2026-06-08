"""
MITRE ATT&CK for ICS Collector — TIER 1 (High Confidence)
Downloads the full ATT&CK ICS STIX bundle and stores each
technique→mitigation pair as one document.
Update frequency: monthly (MITRE releases ~4 times/year).
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import json
import argparse
import requests
from AssetMitigations.collectors.core import store_document, get_last_run, set_last_run
from datetime import datetime, timedelta, timezone

SOURCE          = "MITRE_ATTCK_ICS"
SOURCE_TYPE     = "official"
CONFIDENCE_TIER = "TIER_1_HIGH"
STIX_URL        = ("https://raw.githubusercontent.com/mitre/cti/master/"
                   "ics-attack/ics-attack.json")
HEADERS         = {"User-Agent": "CIARA-Collector/1.0"}


def _should_update():
    last = get_last_run(SOURCE)
    if not last:
        return True
    age = datetime.now(timezone.utc) - datetime.fromisoformat(last)
    return age > timedelta(days=28)


def _fetch_and_store():
    print("\n── MITRE ATT&CK ICS ──")
    r = requests.get(STIX_URL, headers=HEADERS, timeout=60)
    if not r.ok:
        print(f"  ❌ HTTP {r.status_code}")
        return 0
    bundle = r.json()
    objects = bundle.get("objects", [])

    # Index all objects by id
    by_id = {o["id"]: o for o in objects}

    # Build technique → mitigations map via 'mitigates' relationships
    tech_mitigations = {}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
            mit_id  = o["source_ref"]
            tech_id = o["target_ref"]
            tech_mitigations.setdefault(tech_id, []).append(mit_id)

    stored = 0
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue

        tech_id   = o["id"]
        ext_refs  = o.get("external_references", [])
        t_code    = next((r["external_id"] for r in ext_refs
                          if r.get("source_name") == "mitre-attack"), "")
        tech_name = o.get("name", "")
        tech_desc = o.get("description", "")

        mit_ids = tech_mitigations.get(tech_id, [])
        for mid in mit_ids:
            mit_obj  = by_id.get(mid, {})
            mit_code = next((r["external_id"] for r in mit_obj.get("external_references", [])
                             if r.get("source_name") == "mitre-attack"), "")
            mit_name = mit_obj.get("name", "")
            mit_desc = mit_obj.get("description", "")

            paper_id = f"attck_{t_code}_{mit_code}".replace(".", "_")
            text = (
                f"Technique: {t_code} — {tech_name}\n"
                f"Description: {tech_desc}\n\n"
                f"Mitigation: {mit_code} — {mit_name}\n"
                f"{mit_desc}"
            )
            store_document(
                paper_id=paper_id,
                title=f"ATT&CK ICS {t_code} → {mit_code}: {mit_name}",
                source=SOURCE,
                source_type=SOURCE_TYPE,
                confidence_tier=CONFIDENCE_TIER,
                text=text,
                abstract=f"{tech_name}: {mit_name}",
                source_url=f"https://attack.mitre.org/techniques/{t_code}/"
            )
            stored += 1

    # Store techniques with no mitigations (still useful for threat context)
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        tech_id = o["id"]
        if tech_id in tech_mitigations:
            continue
        ext_refs = o.get("external_references", [])
        t_code   = next((r["external_id"] for r in ext_refs
                         if r.get("source_name") == "mitre-attack"), "")
        text = (f"Technique: {t_code} — {o.get('name', '')}\n"
                f"{o.get('description', '')}")
        store_document(
            paper_id=f"attck_{t_code}".replace(".", "_"),
            title=f"ATT&CK ICS {t_code}: {o.get('name', '')}",
            source=SOURCE,
            source_type=SOURCE_TYPE,
            confidence_tier=CONFIDENCE_TIER,
            text=text,
            abstract=o.get("description", "")[:300],
            source_url=f"https://attack.mitre.org/techniques/{t_code}/"
        )
        stored += 1

    set_last_run(SOURCE, stored)
    print(f"  ✅ ATT&CK ICS — {stored} technique/mitigation docs stored")
    return stored


def init():
    _fetch_and_store()

def update():
    if _should_update():
        _fetch_and_store()
    else:
        print(f"\n── MITRE ATT&CK ICS — skipped (updated < 28 days ago) ──")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ATT&CK ICS collector")
    parser.add_argument("--mode", choices=["init", "update"], required=True)
    args = parser.parse_args()
    init() if args.mode == "init" else update()
