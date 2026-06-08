"""
Query Builder — Phase 2
Takes asset context from CIARA and builds 3 targeted search queries:
  Query 1 — Exploitability:   CVE-specific patches and firmware updates
  Query 2 — Accessibility:    Protocol/network exposure mitigations
  Query 3 — Control Gap:      Threat landscape and standard-based controls
"""


def build_queries(asset: dict) -> list:
    """
    asset keys:
        vendor, model, firmware, device_type,
        cves (list), active_protocols (list),
        threat_groups (list), active_standard, required_sl

    Returns list of {"name": str, "text": str}
    """
    vendor       = asset.get("vendor", "")
    model        = asset.get("model", "")
    firmware     = asset.get("firmware", "")
    device_type  = asset.get("device_type", "")
    cves         = asset.get("cves", [])
    protocols    = asset.get("active_protocols", [])
    groups       = asset.get("threat_groups", [])
    standard     = asset.get("active_standard", "")
    sl           = asset.get("required_sl", "")

    cve_ids  = " ".join(cves[:10])
    proto_str = " ".join(protocols[:5])
    group_str = " ".join(groups[:5])

    return [
        {
            "name": "exploitability",
            "text": (
                f"{vendor} {model} {firmware} {cve_ids} "
                f"vulnerability exploit patch firmware update"
            ).strip(),
        },
        {
            "name": "accessibility",
            "text": (
                f"{vendor} {model} {device_type} {proto_str} "
                f"remote access network exposure internet facing mitigation"
            ).strip(),
        },
        {
            "name": "control_gap",
            "text": (
                f"{standard} {sl} {group_str} {device_type} "
                f"OT control gap mitigation defense countermeasure"
            ).strip(),
        },
    ]
