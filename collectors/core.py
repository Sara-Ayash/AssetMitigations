"""
Shared infrastructure for all CIARA collectors.
Every collector imports from here: DB setup, processing pipeline, store_document.
"""

try:
    __import__('pysqlite3')
    import sys as _sys
    _sys.modules['sqlite3'] = _sys.modules.pop('pysqlite3')
except ImportError:
    pass

import os
import re
import io
import json
import sqlite3
import hashlib
import requests
from datetime import datetime, timezone

import chromadb
import feedparser
from bs4 import BeautifulSoup
from dotenv import load_dotenv

load_dotenv()

# ─────────────────────────────────────────────
# PATHS & CONFIG
# ─────────────────────────────────────────────

BASE_DIR      = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH       = os.path.join(BASE_DIR, "chrome_db", "poc_db")
SQLITE_PATH   = os.path.join(BASE_DIR, "chrome_db", "poc_papers.db")
REPORTS_DIR   = os.path.join(BASE_DIR, "data", "reports")
CHUNK_SIZE    = 500
CHUNK_OVERLAP = 50

os.makedirs(DB_PATH, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# ─────────────────────────────────────────────
# DATABASES
# ─────────────────────────────────────────────

chroma_client = chromadb.PersistentClient(path=DB_PATH)
collection    = chroma_client.get_or_create_collection(
    name="mitigations",
    metadata={"hnsw:space": "cosine"}
)

conn   = sqlite3.connect(SQLITE_PATH, check_same_thread=False)
cursor = conn.cursor()

cursor.executescript("""
    CREATE TABLE IF NOT EXISTS papers (
        paper_id        TEXT PRIMARY KEY,
        title           TEXT,
        source          TEXT,
        source_type     TEXT,
        confidence_tier TEXT,
        abstract        TEXT,
        llm_summary     TEXT,
        key_findings    TEXT,
        pdf_url         TEXT,
        source_url      TEXT,
        epss_score      REAL,
        epss_percentile REAL,
        ingested_at     TEXT
    );

    CREATE TABLE IF NOT EXISTS collector_runs (
        source     TEXT PRIMARY KEY,
        last_run   TEXT,
        last_count INTEGER DEFAULT 0
    );
""")
conn.commit()

# Migration: add columns if upgrading from old schema
for col, coltype in [("epss_score", "REAL"), ("epss_percentile", "REAL"),
                     ("key_findings", "TEXT")]:
    try:
        cursor.execute(f"ALTER TABLE papers ADD COLUMN {col} {coltype}")
        conn.commit()
    except Exception:
        pass

# ─────────────────────────────────────────────
# EMBEDDER
# ─────────────────────────────────────────────

EMBED_MODEL = os.getenv("EMBED_MODEL", "all-MiniLM-L6-v2")

class _Embedder:
    """Lazy-loading SentenceTransformer — model loads on first encode() call."""
    _model = None

    def _load(self):
        if self._model is None:
            try:
                from sentence_transformers import SentenceTransformer
                self._model = SentenceTransformer(EMBED_MODEL)
            except ImportError:
                raise RuntimeError(
                    "sentence-transformers not installed. Run: pip install sentence-transformers"
                )
        return self._model

    def encode(self, texts):
        vecs = self._load().encode(texts, normalize_embeddings=True)
        return vecs.tolist()

embedder = _Embedder()

# ─────────────────────────────────────────────
# STEP 1 — CLEAN
# ─────────────────────────────────────────────

def clean_text(text: str) -> str:
    if not text:
        return ""
    text  = BeautifulSoup(text, "html.parser").get_text(separator=" ")
    lines = [l.strip() for l in text.splitlines() if len(l.strip()) > 20]
    text  = " ".join(lines)
    text  = re.sub(r'\s+', ' ', text).strip()
    return text

# ─────────────────────────────────────────────
# STEP 2 — CHUNK
# ─────────────────────────────────────────────

def chunk_text(text: str, chunk_size=CHUNK_SIZE, overlap=CHUNK_OVERLAP):
    words  = text.split()
    chunks = []
    i = 0
    while i < len(words):
        chunk = " ".join(words[i: i + chunk_size])
        if chunk:
            chunks.append(chunk)
        i += chunk_size - overlap
    return chunks

# ─────────────────────────────────────────────
# STEP 3 — CLASSIFY doc_type
# ─────────────────────────────────────────────

def classify_doc_type(text: str) -> str:
    t = text.lower()
    if any(w in t for w in ["firmware", "patch", "update", "version", "fix"]):
        return "firmware_update"
    if any(w in t for w in ["firewall", "segment", "isolat", "network", "vlan", "dmz"]):
        return "network_control"
    if any(w in t for w in ["mfa", "auth", "password", "access control", "rbac"]):
        return "authentication"
    if any(w in t for w in ["apt", "ransomware", "campaign", "ttp", "threat group"]):
        return "threat_intel"
    return "general"

# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def extract_cves(text: str) -> list:
    return list(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)))

def extract_vendors(text: str) -> list:
    known = ["Siemens", "Rockwell", "Schneider", "Honeywell", "ABB",
             "GE", "Emerson", "Yokogawa", "Mitsubishi", "Omron",
             "Claroty", "Dragos", "Nozomi", "Forescout", "Mandiant"]
    return [v for v in known if v.lower() in text.lower()]

# ─────────────────────────────────────────────
# STEPS 4-6 — TAG + EMBED + STORE  (batched)
# ─────────────────────────────────────────────

CHROMA_BATCH_SIZE = 500   # flush to ChromaDB every N chunks

_batch_texts:     list = []
_batch_metadatas: list = []
_batch_ids:       list = []


def flush_batch():
    """Flush accumulated chunks to ChromaDB. Call after bulk-load loops."""
    global _batch_texts, _batch_metadatas, _batch_ids
    if not _batch_texts:
        return
    embeddings = embedder.encode(_batch_texts)
    collection.upsert(documents=_batch_texts, metadatas=_batch_metadatas,
                      ids=_batch_ids, embeddings=embeddings)
    _batch_texts.clear()
    _batch_metadatas.clear()
    _batch_ids.clear()


def store_document(paper_id, title, source, source_type, confidence_tier,
                   text, abstract="", pdf_url="", source_url="", key_findings=""):
    # SQLite: always immediate (used for dedup + EPSS enrichment)
    cursor.execute("""
        INSERT OR REPLACE INTO papers
        (paper_id, title, source, source_type, confidence_tier,
         abstract, key_findings, pdf_url, source_url, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (paper_id, title, source, source_type, confidence_tier,
          abstract, key_findings, pdf_url, source_url,
          datetime.now(timezone.utc).isoformat()))
    conn.commit()

    chunks = chunk_text(clean_text(text))
    if not chunks:
        print(f"  ⚠️  No chunks for {paper_id}")
        return 0

    now = datetime.now(timezone.utc).isoformat()
    for i, chunk in enumerate(chunks):
        _batch_texts.append(chunk)
        _batch_metadatas.append({
            "paper_id":        paper_id,
            "source":          source,
            "source_type":     source_type,
            "confidence_tier": confidence_tier,
            "doc_type":        classify_doc_type(chunk),
            "cves":            json.dumps(extract_cves(chunk)),
            "vendors":         json.dumps(extract_vendors(chunk)),
            "chunk_index":     i,
            "ingested_at":     now,
        })
        _batch_ids.append(f"{paper_id}_chunk_{i}")

    # Auto-flush when batch is full
    if len(_batch_texts) >= CHROMA_BATCH_SIZE:
        flush_batch()
        print(f"    … flushed batch to ChromaDB")

    return len(chunks)


def store_document_quiet(paper_id, title, source, source_type, confidence_tier,
                         text, abstract="", pdf_url="", source_url="", key_findings=""):
    """store_document with no per-document print. Use for bulk loaders (NVD init)."""
    return store_document(paper_id, title, source, source_type, confidence_tier,
                          text, abstract, pdf_url, source_url, key_findings)

# ─────────────────────────────────────────────
# RSS HELPER  (used by blog + vendor collectors)
# ─────────────────────────────────────────────

def fetch_rss_feed(rss_url, source, source_type, confidence_tier,
                   fetch_limit=20, last_run=None):
    stored = 0
    try:
        feed = feedparser.parse(rss_url)
        for entry in feed.entries[:fetch_limit]:
            title   = entry.get("title", f"{source} Post").strip()
            link    = entry.get("link", "")
            summary = clean_text(
                BeautifulSoup(entry.get("summary", ""), "html.parser")
                .get_text(separator=" ", strip=True)
            )
            if not summary:
                continue
            paper_id = f"rss_{source.lower().replace(' ', '_')}_{abs(hash(link))}"
            print(f"  [{source}] {title[:70]}...")
            store_document(
                paper_id=paper_id, title=title, source=source,
                source_type=source_type, confidence_tier=confidence_tier,
                text=summary, abstract=summary[:300], source_url=link
            )
            stored += 1
    except Exception as e:
        print(f"  ⚠️  RSS {rss_url} failed: {e}")
    return stored

# ─────────────────────────────────────────────
# PDF HELPER  (used by Tier 3 report collectors)
# ─────────────────────────────────────────────

def _parse_pdf_bytes(content: bytes) -> str:
    try:
        import pdfplumber
        with pdfplumber.open(io.BytesIO(content)) as pdf:
            return "\n".join(page.extract_text() or "" for page in pdf.pages)
    except ImportError:
        pass
    try:
        import PyPDF2
        reader = PyPDF2.PdfReader(io.BytesIO(content))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    except ImportError:
        pass
    print("  ⚠️  No PDF library. Install: pip install pdfplumber")
    return ""

def fetch_pdf(report_name: str, try_url: str = None):
    """Try URL first; fall back to data/reports/ folder. Returns (text, url)."""
    if try_url:
        try:
            r = requests.get(try_url, timeout=30,
                             headers={"User-Agent": "Mozilla/5.0"},
                             allow_redirects=True)
            ct = r.headers.get("Content-Type", "")
            if r.ok and "pdf" in ct:
                return _parse_pdf_bytes(r.content), try_url
            print(f"  ⚠️  URL blocked ({r.status_code}), checking local folder...")
        except Exception as e:
            print(f"  ⚠️  URL fetch failed ({e}), checking local folder...")

    for fname in os.listdir(REPORTS_DIR):
        if report_name.lower() in fname.lower() and fname.lower().endswith(".pdf"):
            fpath = os.path.join(REPORTS_DIR, fname)
            print(f"  📄 Found local file: {fname}")
            with open(fpath, "rb") as f:
                return _parse_pdf_bytes(f.read()), f"file://{fpath}"

    print(f"  ⚠️  No PDF found for '{report_name}'. Place it in {REPORTS_DIR}/")
    return None, None

# ─────────────────────────────────────────────
# RUN TRACKING
# ─────────────────────────────────────────────

def get_last_run(source: str):
    cursor.execute("SELECT last_run FROM collector_runs WHERE source = ?", (source,))
    row = cursor.fetchone()
    return row[0] if row else None

def set_last_run(source: str, count: int = 0):
    cursor.execute("""
        INSERT OR REPLACE INTO collector_runs (source, last_run, last_count)
        VALUES (?, ?, ?)
    """, (source, datetime.now(timezone.utc).isoformat(), count))
    conn.commit()
