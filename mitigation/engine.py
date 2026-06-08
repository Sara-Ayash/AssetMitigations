"""
Mitigation Engine — Phase 2
Main entry point: asset context → mitigation steps.

Pipeline:
  1. Check cache
  2. Build 3 queries from asset context
  3. Retrieve + enrich chunks from ChromaDB / SQLite
  4. Call OpenAI to generate steps
  5. Parse + validate response
  6. Cache result
  7. Return steps

Usage:
    from mitigation.engine import get_mitigations

    steps = get_mitigations({
        "vendor":           "Siemens",
        "model":            "S7-1200",
        "firmware":         "V4.5.0",
        "device_type":      "PLC",
        "cves":             ["CVE-2023-44317"],
        "active_protocols": ["Modbus", "OPC-UA"],
        "threat_groups":    ["SANDWORM"],
        "active_standard":  "IEC-62443",
        "required_sl":      "SL-2",
        "score":            7.5,
        "exploitability":   0.9,
        "accessibility":    0.8,
        "control_gap":      0.6,
    })
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from datetime import datetime, timezone
from AssetMitigations.mitigation import cache as _cache
from AssetMitigations.mitigation.query_builder import build_queries
from AssetMitigations.mitigation.retriever import retrieve
from AssetMitigations.mitigation.generator import generate
from AssetMitigations.mitigation.parser import parse


def get_mitigations(asset: dict, use_cache: bool = True) -> dict:
    """
    Returns:
    {
        "asset":        asset dict,
        "steps":        [ {step, component, impact_tier, score_delta,
                           source, source_url, confidence_tier,
                           practical_notes, low_confidence}, ... ],
        "cached":       bool,
        "chunk_count":  int,
        "generated_at": ISO timestamp str
    }
    """
    # ── 1. Cache check ──────────────────────────────────────────────────
    # if use_cache:
    #     cached_steps = _cache.get(asset)
    #     if cached_steps is not None:
    #         print(f"  ✅ Cache hit for {asset.get('vendor')} {asset.get('model')}")
    #         return {
    #             "asset":        asset,
    #             "steps":        cached_steps,
    #             "cached":       True,
    #             "chunk_count":  0,
    #             "generated_at": datetime.now(timezone.utc).isoformat(),
    #         }

    # ── 2. Build queries ─────────────────────────────────────────────────
    queries = build_queries(asset)
    print(f"\n  Queries built:")
    for q in queries:
        print(f"    [{q['name']}] {q['text']}")

    # ── 3. Retrieve chunks ───────────────────────────────────────────────
    print(f"\n  Retrieving from ChromaDB...")
    chunks = retrieve(queries, asset)
    print(f"  Retrieved {len(chunks)} unique chunks")

    if not chunks:
        return {
            "asset":        asset,
            "steps":        [],
            "cached":       False,
            "chunk_count":  0,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "error":        "No relevant content found in DB. Run collectors first.",
        }

    # ── 4. Generate ───────────────────────────────────────────────────────
    print(f"\n  Calling OpenAI ({len(chunks)} chunks)...")
    raw = generate(asset, chunks)

    # ── 5. Parse ──────────────────────────────────────────────────────────
    steps = parse(raw)
    print(f"\n  Generated {len(steps)} mitigation steps")

    # ── 6. Cache ──────────────────────────────────────────────────────────
    _cache.set(asset, steps)

    return {
        "asset":        asset,
        "steps":        steps,
        "cached":       False,
        "chunk_count":  len(chunks),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def print_steps(result: dict) -> None:
    """Pretty-print mitigation steps to console."""
    asset = result["asset"]
    steps = result["steps"]

    print("\n" + "=" * 60)
    print(f"MITIGATION STEPS — {asset.get('vendor')} {asset.get('model')} {asset.get('firmware')}")
    print(f"CVEs: {', '.join(asset.get('cves', []))}")
    print(f"Generated: {result['generated_at']}  |  Cached: {result['cached']}")
    print("=" * 60)

    if not steps:
        print("  No mitigation steps generated.")
        return

    for i, s in enumerate(steps, 1):
        flag = " ⚠️ LOW CONFIDENCE" if s.get("low_confidence") else ""
        print(f"\n  Step {i}: {s['step']}{flag}")
        print(f"  Component:    {s['component']}")
        print(f"  Impact:       {s['impact_tier']}  |  Score delta: {s['score_delta']}")
        print(f"  Source:       {s['source']} ({s['confidence_tier']})")
        if s.get("source_url"):
            print(f"  URL:          {s['source_url']}")
        print(f"  Notes:        {s['practical_notes']}")

    total_delta = sum(s["score_delta"] for s in steps)
    print(f"\n  Total score reduction if all steps applied: {total_delta:.1f}")
    print("=" * 60)


# ── CLI: python mitigation/engine.py ─────────────────────────────────────────
if __name__ == "__main__":
    test_asset = {
        "vendor":           "Siemens",
        "model":            "S7-1200",
        "firmware":         "V4.5.0",
        "device_type":      "PLC",
        "cves":             ["CVE-2023-44317", "CVE-2019-13945"],
        "active_protocols": ["Modbus", "OPC-UA", "S7comm"],
        "threat_groups":    ["SANDWORM", "XENOTIME"],
        "active_standard":  "IEC-62443",
        "required_sl":      "SL-2",
        "score":            7.5,
        "exploitability":   0.9,
        "accessibility":    0.8,
        "control_gap":      0.6,
    }

    result = get_mitigations(test_asset)
    print_steps(result)
