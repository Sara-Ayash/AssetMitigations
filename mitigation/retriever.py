"""
Retriever — Phase 2
Step 1: embed each query and search ChromaDB (top-10 per query)
Step 2: enrich each unique paper_id with SQLite metadata
Returns a deduplicated, enriched list of chunks sorted by confidence tier.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import json
from AssetMitigations.collectors.core import collection, cursor, embedder

TIER_RANK = {
    "TIER_1_HIGH":        1,
    "TIER_2_MEDIUM_HIGH": 2,
    "TIER_3_MEDIUM":      3,
    "TIER_4_LOW_MEDIUM":  4,
    "TIER_5_LOW":         5,
}
TOP_K_PER_QUERY    = 10
MIN_SIMILARITY     = 0.55   # below this = semantically unrelated, discard


def _build_filter(vendor: str, cves: list) -> dict | None:
    """Build ChromaDB metadata filter for vendor OR first CVE."""
    conditions = []
    if vendor:
        conditions.append({"vendors": {"$contains": vendor}})
    if cves:
        conditions.append({"cves": {"$contains": cves[0]}})
    if len(conditions) == 2:
        return {"$or": conditions}
    if conditions:
        return conditions[0]
    return None


def _enrich_with_sqlite(paper_id: str) -> dict:
    """Fetch paper-level metadata from SQLite for a given paper_id."""
    cursor.execute("""
        SELECT title, source, confidence_tier, abstract,
               llm_summary, key_findings, source_url, pdf_url
        FROM papers WHERE paper_id = ?
    """, (paper_id,))
    row = cursor.fetchone()
    if not row:
        return {}
    return {
        "title":          row[0] or "",
        "source":         row[1] or "",
        "confidence_tier": row[2] or "",
        "abstract":       row[3] or "",
        "llm_summary":    row[4] or "",
        "key_findings":   row[5] or "",
        "source_url":     row[6] or "",
        "pdf_url":        row[7] or "",
    }


def retrieve(queries: list, asset: dict, top_k: int = TOP_K_PER_QUERY) -> list:
    """
    queries: list of {"name": str, "text": str}  (from query_builder)
    asset:   full asset context dict

    Returns list of enriched chunk dicts, deduplicated and sorted by tier.
    """
    vendor    = asset.get("vendor", "")
    cves      = asset.get("cves", [])
    db_filter = _build_filter(vendor, cves)

    seen_chunks: set  = set()
    seen_papers: dict = {}
    results:     list = []

    n_available = collection.count()
    if n_available == 0:
        print("  ⚠️  ChromaDB is empty — run collectors first")
        return []

    for q in queries:
        embedding = embedder.encode([q["text"]])
        n = min(top_k, n_available)

        try:
            qparams = {"query_embeddings": embedding, "n_results": n}
            if db_filter:
                qparams["where"] = db_filter
            res = collection.query(**qparams)
        except Exception as e:
            print(f"  ⚠️  ChromaDB query failed for '{q['name']}': {e}")
            continue

        docs      = res["documents"][0]
        metas     = res["metadatas"][0]
        distances = res["distances"][0]

        for doc, meta, dist in zip(docs, metas, distances):
            similarity = round(1 - dist, 3)
            if similarity < MIN_SIMILARITY:
                continue   # semantically unrelated — discard

            chunk_id = f"{meta.get('paper_id','')}_{meta.get('chunk_index',0)}"
            if chunk_id in seen_chunks:
                continue
            seen_chunks.add(chunk_id)

            paper_id = meta.get("paper_id", "")
            if paper_id not in seen_papers:
                seen_papers[paper_id] = _enrich_with_sqlite(paper_id)

            paper = seen_papers[paper_id]
            results.append({
                "query_name":     q["name"],
                "chunk_text":     doc,
                "similarity":     similarity,
                "paper_id":       paper_id,
                "source":         meta.get("source", paper.get("source", "")),
                "source_url":     paper.get("source_url", ""),
                "confidence_tier": meta.get("confidence_tier",
                                            paper.get("confidence_tier", "")),
                "doc_type":       meta.get("doc_type", ""),
                "cves":           json.loads(meta.get("cves", "[]")),
                "vendors":        json.loads(meta.get("vendors", "[]")),
                "title":          paper.get("title", ""),
                "abstract":       paper.get("abstract", ""),
                "llm_summary":    paper.get("llm_summary", ""),
                "key_findings":   paper.get("key_findings", ""),
            })

    # Sort: higher confidence tier first, then similarity
    results.sort(key=lambda c: (
        TIER_RANK.get(c["confidence_tier"], 9),
        -c["similarity"]
    ))

    return results
