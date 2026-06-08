"""
Generator — Phase 2
Calls OpenAI with asset context + retrieved chunks.
Returns raw JSON list of mitigation steps.
Env: OPENAI_API_KEY, OPENAI_MODEL (default: gpt-4o)
"""

import os
import json
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")

def _client():
    key = os.getenv("OPENAI_API_KEY", "")
    if not key:
        raise RuntimeError("OPENAI_API_KEY not set in .env")
    return OpenAI(api_key=key)

SYSTEM_PROMPT = """You are an OT/ICS cybersecurity expert generating mitigation steps for industrial assets.

Given an asset's context and retrieved security intelligence, produce a list of concrete, prioritized mitigation steps.

Rules:
- Base EVERY step on the retrieved security intelligence provided — do not invent steps
- Be specific to the vendor, model, and firmware version given
- Prioritize steps from higher confidence tiers (TIER_1_HIGH > TIER_2_MEDIUM_HIGH > TIER_3_MEDIUM > TIER_4_LOW_MEDIUM > TIER_5_LOW)
- Return 3 to 8 steps maximum
- Order steps by impact: highest score reduction first
- Each step must be a clear, actionable instruction (imperative sentence)

Return ONLY a valid JSON object with a single key "steps" containing an array. Each element must have exactly these fields:
{
  "step": "short imperative action (max 15 words)",
  "component": "Exploitability | Accessibility | ControlGap",
  "impact_tier": "HIGH | MEDIUM | LOW",
  "score_delta": -2.5,
  "source": "source name",
  "source_url": "url or empty string",
  "confidence_tier": "TIER_1_HIGH | TIER_2_MEDIUM_HIGH | TIER_3_MEDIUM | TIER_4_LOW_MEDIUM | TIER_5_LOW",
  "practical_notes": "2-3 sentences with implementation details specific to this asset"
}"""


def _format_asset(asset: dict) -> str:
    cves  = ", ".join(asset.get("cves", [])[:10]) or "none"
    protos = ", ".join(asset.get("active_protocols", [])) or "unknown"
    groups = ", ".join(asset.get("threat_groups", [])) or "unknown"
    return (
        f"Vendor:           {asset.get('vendor', 'unknown')}\n"
        f"Model:            {asset.get('model', 'unknown')}\n"
        f"Firmware:         {asset.get('firmware', 'unknown')}\n"
        f"Device type:      {asset.get('device_type', 'unknown')}\n"
        f"CVEs:             {cves}\n"
        f"Active protocols: {protos}\n"
        f"Threat groups:    {groups}\n"
        f"Standard:         {asset.get('active_standard', 'unknown')}\n"
        f"Required SL:      {asset.get('required_sl', 'unknown')}\n"
        f"Risk score:       {asset.get('score', 'unknown')}\n"
        f"Exploitability:   {asset.get('exploitability', 'unknown')}\n"
        f"Accessibility:    {asset.get('accessibility', 'unknown')}\n"
        f"Control gap:      {asset.get('control_gap', 'unknown')}"
    )


def _format_chunks(chunks: list) -> str:
    if not chunks:
        return "No relevant security intelligence retrieved."

    lines = []
    for i, c in enumerate(chunks[:20], 1):  # cap at 20 chunks to stay within context
        lines.append(
            f"[{i}] Source: {c['source']} ({c['confidence_tier']}) | "
            f"Query: {c['query_name']} | Similarity: {c['similarity']}\n"
            f"     Title: {c['title']}\n"
            f"     URL: {c['source_url']}\n"
            f"     Text: {c['chunk_text'][:400]}"
        )
    return "\n\n".join(lines)


def generate(asset: dict, chunks: list) -> str:
    """
    Calls OpenAI and returns raw response text (JSON string).
    Raises on API error.
    """
    user_prompt = (
        f"## Asset Context\n{_format_asset(asset)}\n\n"
        f"## Retrieved Security Intelligence ({len(chunks)} chunks)\n"
        f"{_format_chunks(chunks)}\n\n"
        f'Generate mitigation steps as: {{"steps": [ ... ]}}'
    )

    response = _client().chat.completions.create(
        model=MODEL,
        temperature=0.2,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_prompt},
        ],
    )

    return response.choices[0].message.content
