"""
CIARA Collectors — Run All
Runs every collector in tier order.
Each collector failure is caught and logged so one failure won't stop the rest.

Usage:
    python collectors/run_all.py --mode init     # full bulk load (run once at install)
    python collectors/run_all.py --mode update   # incremental updates (run daily/weekly via cron)

Cron examples:
    # Daily update at 2am
    0 2 * * * cd /home/radiflow/Asset\ Mitigations && python collectors/run_all.py --mode update

    # EPSS daily enrichment at 3am (after NVD is updated)
    0 3 * * * cd /home/radiflow/Asset\ Mitigations && python collectors/tier1/epss.py --mode update
"""

import sys, os

from AssetMitigations.collectors.tier1 import attck_ics, cisa_kev, d3fend, epss, nvd
from AssetMitigations.collectors.tier2 import arxiv, core_api, ieee
from AssetMitigations.collectors.tier3 import cisa_incidents, claroty_report, crowdstrike, dragos_report, forescout_report, mandiant_ir
from AssetMitigations.collectors.tier4 import claroty_blog, dragos_blog, forescout_blog, nozomi_blog
from AssetMitigations.collectors.tier5 import github_issues, reddit, stack_exchange
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
import traceback
from datetime import datetime, timezone

global COLLECTORS


# ── Tier 1 — Official / High Confidence ──────────────────────────────────────
from AssetMitigations.collectors.tier1 import vendor_rss

# ── Tier 2 — Academic / Medium-High Confidence ───────────────────────────────
from AssetMitigations.collectors.tier2 import semantic_scholar

# ── Tier 3 — Research Reports / Medium Confidence ────────────────────────────
from AssetMitigations.collectors.tier3 import (nozomi_report)

# ── Tier 4 — Blogs / Low-Medium Confidence ───────────────────────────────────
from AssetMitigations.collectors.tier4 import (sans_ics)

# ── Tier 5 — Community / Low Confidence ──────────────────────────────────────
from AssetMitigations.collectors.tier5 import vendor_forums


COLLECTORS = [
    # (label,                   module,              tier)
    # ("NVD",                     nvd,                 1),
    ("CISA KEV",                cisa_kev,            1),
    ("ATT&CK ICS",              attck_ics,           1),
    ("D3FEND",                  d3fend,              1),
    ("Vendor RSS",              vendor_rss,          1),
    ("EPSS Enrichment",         epss,                1),   # must run after NVD
    ("arXiv",                   arxiv,               2),
    ("Semantic Scholar",        semantic_scholar,    2),
    ("CORE API",                core_api,            2),
    ("IEEE",                    ieee,                2),
    ("CISA Incidents",          cisa_incidents,      3),
    ("Mandiant IR",             mandiant_ir,         3),
    ("CrowdStrike",             crowdstrike,         3),
    ("Dragos Report",           dragos_report,       3),
    ("Claroty Report",          claroty_report,      3),
    ("Nozomi Report",           nozomi_report,       3),
    ("Forescout Report",        forescout_report,    3),
    ("Dragos Blog",             dragos_blog,         4),
    ("Claroty Blog",            claroty_blog,        4),
    ("Nozomi Blog",             nozomi_blog,         4),
    ("SANS ICS",                sans_ics,            4),
    ("Forescout Blog",          forescout_blog,      4),
    ("Reddit",                  reddit,              5),
    ("GitHub Issues",           github_issues,       5),
    ("Stack Exchange",          stack_exchange,      5),
    ("Vendor Forums",           vendor_forums,       5),
]


def run(mode: str):
    started  = datetime.now(timezone.utc)
    success  = []
    failures = []

    print("=" * 60)
    print(f"CIARA Collectors — {mode.upper()}")
    print(f"Started: {started.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("=" * 60)

    for label, module, tier in COLLECTORS:
        try:
            fn = module.init if mode == "init" else module.update
            fn()
            success.append(label)
        except Exception as e:
            print(f"\n  ❌ {label} FAILED: {e}")
            traceback.print_exc()
            failures.append((label, str(e)))

    elapsed = (datetime.now(timezone.utc) - started).seconds
    print("\n" + "=" * 60)
    print(f"DONE in {elapsed}s")
    print(f"  ✅ {len(success)} succeeded: {', '.join(success)}")
    if failures:
        print(f"  ❌ {len(failures)} failed:")
        for label, err in failures:
            print(f"      {label}: {err}")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run all CIARA collectors")
    parser.add_argument("--mode", choices=["init", "update"], required=True,
                        help="init = full bulk load; update = incremental since last run")
    parser.add_argument("--tier", type=int, choices=[1, 2, 3, 4, 5],
                        help="run only collectors from this tier")
    args = parser.parse_args()

    if args.tier:
        COLLECTORS = [(l, m, t) for l, m, t in COLLECTORS if t == args.tier]
        print(f"Filtering to Tier {args.tier} only ({len(COLLECTORS)} collectors)")

    run(args.mode)
