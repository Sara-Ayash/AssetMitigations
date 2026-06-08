"""
Mitigation Cache — Phase 2
SQLite-backed cache keyed on asset fingerprint (vendor + model + firmware + sorted CVEs).
TTL: 24 hours by default.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import json
import hashlib
from datetime import datetime, timedelta, timezone
from AssetMitigations.collectors.core import conn, cursor

TTL_HOURS = 24

# Create cache table if not present
cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitigation_cache (
        cache_key    TEXT PRIMARY KEY,
        asset_json   TEXT,
        steps_json   TEXT,
        created_at   TEXT
    )
""")
conn.commit()


def _fingerprint(asset: dict) -> str:
    """Stable hash of the asset's identity fields."""
    key = json.dumps({
        "vendor":   asset.get("vendor", "").lower().strip(),
        "model":    asset.get("model", "").lower().strip(),
        "firmware": asset.get("firmware", "").lower().strip(),
        "cves":     sorted(c.upper() for c in asset.get("cves", [])),
    }, sort_keys=True)
    return hashlib.sha256(key.encode()).hexdigest()


def get(asset: dict) -> list | None:
    """Return cached steps if they exist and are within TTL, else None."""
    key = _fingerprint(asset)
    cursor.execute(
        "SELECT steps_json, created_at FROM mitigation_cache WHERE cache_key = ?",
        (key,)
    )
    row = cursor.fetchone()
    if not row:
        return None

    created = datetime.fromisoformat(row[1])
    if datetime.now(timezone.utc) - created > timedelta(hours=TTL_HOURS):
        cursor.execute("DELETE FROM mitigation_cache WHERE cache_key = ?", (key,))
        conn.commit()
        return None

    return json.loads(row[0])


def set(asset: dict, steps: list) -> None:
    """Cache mitigation steps for this asset."""
    key = _fingerprint(asset)
    cursor.execute("""
        INSERT OR REPLACE INTO mitigation_cache (cache_key, asset_json, steps_json, created_at)
        VALUES (?, ?, ?, ?)
    """, (key, json.dumps(asset), json.dumps(steps),
          datetime.now(timezone.utc).isoformat()))
    conn.commit()


def invalidate(asset: dict) -> None:
    """Force re-generation for this asset on next call."""
    cursor.execute(
        "DELETE FROM mitigation_cache WHERE cache_key = ?",
        (_fingerprint(asset),)
    )
    conn.commit()
