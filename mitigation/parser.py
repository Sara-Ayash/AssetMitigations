"""
Parser — Phase 2
Validates and normalises the raw JSON from the generator.
Flags low-confidence steps and fills in missing optional fields.
"""

import json

REQUIRED_FIELDS = {"step", "component", "impact_tier", "score_delta",
                   "source", "confidence_tier", "practical_notes"}

VALID_COMPONENTS   = {"Exploitability", "Accessibility", "ControlGap"}
VALID_IMPACT_TIERS = {"HIGH", "MEDIUM", "LOW"}
VALID_CONF_TIERS   = {"TIER_1_HIGH", "TIER_2_MEDIUM_HIGH", "TIER_3_MEDIUM",
                      "TIER_4_LOW_MEDIUM", "TIER_5_LOW"}
LOW_CONF_TIERS     = {"TIER_4_LOW_MEDIUM", "TIER_5_LOW"}


def parse(raw: str) -> list:
    """
    raw: JSON string from generator (may be wrapped in {"steps": [...]} or bare [...])
    Returns list of validated step dicts.
    Raises ValueError if JSON is unparseable or no valid steps found.
    """
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Generator returned invalid JSON: {e}\nRaw: {raw[:300]}")

    # Unwrap if generator returned {"steps": [...]} or {"mitigations": [...]}
    if isinstance(data, dict):
        # Single step returned directly as an object — wrap it
        if "step" in data and "component" in data:
            data = [data]
        else:
            for key in ("steps", "mitigations", "results", "mitigation_steps"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                # Try the first list value in the dict
                lists = [v for v in data.values() if isinstance(v, list)]
                if lists:
                    data = lists[0]
                else:
                    raise ValueError(f"Unexpected JSON structure: {list(data.keys())}")

    if not isinstance(data, list):
        raise ValueError(f"Expected a JSON array, got {type(data).__name__}")

    steps = []
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            continue

        missing = REQUIRED_FIELDS - item.keys()
        if missing:
            print(f"  ⚠️  Step {i+1} missing fields {missing} — skipping")
            continue

        # Normalise and clamp fields
        step = {
            "step":            str(item["step"]).strip(),
            "component":       item["component"] if item["component"] in VALID_COMPONENTS else "Exploitability",
            "impact_tier":     item["impact_tier"] if item["impact_tier"] in VALID_IMPACT_TIERS else "MEDIUM",
            "score_delta":     max(-5.0, min(0.0, float(item["score_delta"]))),
            "source":          str(item.get("source", "")).strip(),
            "source_url":      str(item.get("source_url", "")).strip(),
            "confidence_tier": item["confidence_tier"] if item["confidence_tier"] in VALID_CONF_TIERS else "TIER_3_MEDIUM",
            "practical_notes": str(item["practical_notes"]).strip(),
            "low_confidence":  item["confidence_tier"] in LOW_CONF_TIERS,
        }
        steps.append(step)

    if not steps:
        raise ValueError("No valid steps found in generator response")

    # Sort: highest impact (most negative score_delta) first
    steps.sort(key=lambda s: s["score_delta"])
    return steps
