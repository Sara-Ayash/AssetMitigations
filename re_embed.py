"""
Re-Embed Script
Rebuilds ChromaDB from SQLite using SentenceTransformer (384-dim).
Wipes the old 128-dim ChromaDB BEFORE importing collectors.core so the
collection is created fresh with the correct dimension.

Usage:
    source 3.11_venv/bin/activate
    python re_embed.py
"""

import sys, os
sys.path.insert(0, '.')

# Patch pysqlite3 before any sqlite3 import
try:
    __import__('pysqlite3')
    sys.modules['sqlite3'] = sys.modules.pop('pysqlite3')
except ImportError:
    pass

import json
import shutil
import sqlite3

# ── Wipe old ChromaDB BEFORE importing collectors.core ────────────────────────
# core.py opens the collection at module level; if the old 128-dim data exists
# on disk it sets the dimension constraint before we can delete it.
BASE_DIR  = os.path.dirname(os.path.abspath(__file__))
DB_PATH   = os.path.join(BASE_DIR, "chrome_db", "poc_db")
SQLITE_PATH = os.path.join(BASE_DIR, "chrome_db", "poc_papers.db")

if os.path.exists(DB_PATH):
    shutil.rmtree(DB_PATH)
    print(f"  Wiped old ChromaDB ({DB_PATH})")
os.makedirs(DB_PATH, exist_ok=True)

# ── Now safe to import — core.py will create a fresh collection ───────────────
from AssetMitigations.collectors.core import (
    chunk_text, clean_text, classify_doc_type,
    extract_cves, extract_vendors, embedder,
    collection, CHUNK_SIZE, CHUNK_OVERLAP
)

BATCH_SIZE = 500


def rebuild():
    print("=" * 60)
    print("Re-Embed: rebuilding ChromaDB with SentenceTransformer (384-dim)")
    print("=" * 60)

    # Load all papers from SQLite
    conn   = sqlite3.connect(SQLITE_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT paper_id, source, source_type, confidence_tier, abstract FROM papers"
    )
    papers = cursor.fetchall()
    conn.close()

    total = len(papers)
    print(f"  Papers in SQLite: {total:,}\n")

    batch_texts:     list = []
    batch_metadatas: list = []
    batch_ids:       list = []
    stored_chunks        = 0
    stored_papers        = 0
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()

    def flush():
        nonlocal stored_chunks
        if not batch_texts:
            return
        embeddings = embedder.encode(batch_texts)
        collection.upsert(
            documents  = batch_texts,
            metadatas  = batch_metadatas,
            ids        = batch_ids,
            embeddings = embeddings
        )
        stored_chunks += len(batch_texts)
        batch_texts.clear()
        batch_metadatas.clear()
        batch_ids.clear()

    for paper_id, source, source_type, confidence_tier, abstract in papers:
        text   = abstract or ""
        chunks = chunk_text(clean_text(text))
        if not chunks:
            continue

        for j, chunk in enumerate(chunks):
            batch_texts.append(chunk)
            batch_metadatas.append({
                "paper_id":        paper_id     or "",
                "source":          source        or "",
                "source_type":     source_type   or "",
                "confidence_tier": confidence_tier or "",
                "doc_type":        classify_doc_type(chunk),
                "cves":            json.dumps(extract_cves(chunk)),
                "vendors":         json.dumps(extract_vendors(chunk)),
                "chunk_index":     j,
                "ingested_at":     now,
            })
            batch_ids.append(f"{paper_id}_chunk_{j}")

            if len(batch_texts) >= BATCH_SIZE:
                flush()

        stored_papers += 1
        if stored_papers % 5000 == 0:
            flush()
            pct = stored_papers / total * 100
            print(f"  … {stored_papers:,}/{total:,} ({pct:.0f}%) | {stored_chunks:,} chunks")

    flush()

    print(f"\n  ✅ Done")
    print(f"  Papers processed : {stored_papers:,}")
    print(f"  Chunks stored    : {stored_chunks:,}")
    print(f"  ChromaDB total   : {collection.count():,}")
    print("=" * 60)


if __name__ == "__main__":
    rebuild()
