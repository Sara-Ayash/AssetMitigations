"""
CIARA Mitigations — POC Collectors
Fetches one document from each tier source,
processes it, stores in DB, and runs a test search.
"""

__import__('pysqlite3')
import sys
sys.modules['sqlite3'] = sys.modules.pop('pysqlite3')

import os
import json
import time
import sqlite3
import requests
import hashlib
import feedparser
import chromadb
import numpy as np

from bs4      import BeautifulSoup
from datetime import datetime


# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

DB_PATH       = "chrome_db/poc_db"
SQLITE_PATH   = "chrome_db/poc_papers.db"
EMBED_MODEL   = "all-MiniLM-L6-v2"
CHUNK_SIZE    = 500   # tokens (approx words * 1.3)
CHUNK_OVERLAP = 50
FETCH_LIMIT   = 20   # max papers/entries to retrieve per source


# ─────────────────────────────────────────────
# SETUP
# ─────────────────────────────────────────────

print("Setting up DB and embedder...")

# ChromaDB
chroma_client = chromadb.PersistentClient(path=DB_PATH)
collection    = chroma_client.get_or_create_collection(
    name     = "mitigations",
    metadata = {"hnsw:space": "cosine"}
)

# SQLite
conn   = sqlite3.connect(SQLITE_PATH)
cursor = conn.cursor()
cursor.execute("""
    CREATE TABLE IF NOT EXISTS papers (
        paper_id        TEXT PRIMARY KEY,
        title           TEXT,
        source          TEXT,
        source_type     TEXT,
        confidence_tier TEXT,
        abstract        TEXT,
        llm_summary     TEXT,
        pdf_url         TEXT,
        source_url      TEXT,
        ingested_at     TEXT
    )
""")
conn.commit()

# Simple deterministic embedder for POC (no external model needed)
class SimpleEmbedder:
    """
    Lightweight hash-based embedder for POC purposes.
    In production, replace with SentenceTransformer('all-MiniLM-L6-v2').
    """
    DIM = 128

    def encode(self, texts):
        result = []
        for text in texts:
            vec = []
            words = text.lower().split()
            for i in range(self.DIM):
                seed  = hashlib.md5(f"{i}:{' '.join(words[i::self.DIM])}".encode()).digest()
                value = (int.from_bytes(seed[:4], "big") / 2**32) * 2 - 1
                vec.append(value)
            norm = max(sum(v**2 for v in vec)**0.5, 1e-9)
            result.append([v / norm for v in vec])
        return result

embedder = SimpleEmbedder()

print("Setup complete.\n")


# ─────────────────────────────────────────────
# PROCESSING HELPERS
# ─────────────────────────────────────────────

def clean_text(text):
    """Remove extra whitespace and boilerplate."""
    if not text:
        return ""
    lines   = text.splitlines()
    cleaned = [line.strip() for line in lines if len(line.strip()) > 20]
    return " ".join(cleaned)


def chunk_text(text, chunk_size=CHUNK_SIZE, overlap=CHUNK_OVERLAP):
    """Split text into overlapping chunks by word count."""
    words  = text.split()
    chunks = []
    i      = 0
    while i < len(words):
        chunk = " ".join(words[i : i + chunk_size])
        if chunk:
            chunks.append(chunk)
        i += chunk_size - overlap
    return chunks


def classify_doc_type(text):
    """Classify chunk into a doc_type based on keywords."""
    text_lower = text.lower()
    if any(w in text_lower for w in ["firmware", "patch", "update", "version", "fix"]):
        return "firmware_update"
    if any(w in text_lower for w in ["firewall", "segment", "isolat", "network", "vlan", "dmz"]):
        return "network_control"
    if any(w in text_lower for w in ["mfa", "auth", "password", "access control", "rbac"]):
        return "authentication"
    if any(w in text_lower for w in ["apt", "ransomware", "campaign", "ttp", "threat group"]):
        return "threat_intel"
    return "general"


def extract_cves(text):
    """Extract CVE IDs from text."""
    import re
    return re.findall(r"CVE-\d{4}-\d{4,7}", text)


def extract_vendors(text):
    """Extract known vendor names from text."""
    vendors = ["Siemens", "Rockwell", "Schneider", "Honeywell", "ABB",
               "GE", "Emerson", "Yokogawa", "Mitsubishi", "Omron"]
    found   = [v for v in vendors if v.lower() in text.lower()]
    return found


def store_document(paper_id, title, source, source_type,
                   confidence_tier, text, abstract="",
                   pdf_url="", source_url=""):
    """Process text into chunks and store in ChromaDB + SQLite."""

    # SQLite
    cursor.execute("""
        INSERT OR REPLACE INTO papers
        (paper_id, title, source, source_type, confidence_tier,
         abstract, pdf_url, source_url, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (paper_id, title, source, source_type, confidence_tier,
          abstract, pdf_url, source_url,
          datetime.utcnow().isoformat()))
    conn.commit()

    # Chunk + embed + store in ChromaDB
    chunks = chunk_text(clean_text(text))
    if not chunks:
        print(f"  ⚠️  No chunks generated for {paper_id}")
        return 0

    texts      = []
    metadatas  = []
    ids        = []
    embeddings = []

    for i, chunk in enumerate(chunks):
        chunk_id = f"{paper_id}_chunk_{i}"
        texts.append(chunk)
        metadatas.append({
            "paper_id":        paper_id,
            "source":          source,
            "source_type":     source_type,
            "confidence_tier": confidence_tier,
            "doc_type":        classify_doc_type(chunk),
            "cves":            json.dumps(extract_cves(chunk)),
            "vendors":         json.dumps(extract_vendors(chunk)),
            "chunk_index":     i
        })
        ids.append(chunk_id)

    embeddings = embedder.encode(texts)

    collection.upsert(
        documents  = texts,
        metadatas  = metadatas,
        ids        = ids,
        embeddings = embeddings
    )

    print(f"  ✅ Stored {len(chunks)} chunks from {source}")
    return len(chunks)


# ─────────────────────────────────────────────
# TIER 1 — NVD
# ─────────────────────────────────────────────

def fetch_tier1_nvd():
    print("\n── TIER 1: NVD ──")
    url      = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    keywords = [
        "ICS industrial control system vulnerability",
        "SCADA PLC OT security exploit",
        "Siemens Rockwell Schneider firmware vulnerability",
    ]
    stored = 0
    seen   = set()

    for keyword in keywords:
        if stored >= FETCH_LIMIT:
            break
        params = {
            "keywordSearch":  keyword,
            "resultsPerPage": FETCH_LIMIT - stored,
            "sortBy":         "published",
            "sortOrder":      "dsc",
        }
        try:
            response = requests.get(url, params=params, timeout=20)
            if not response.ok:
                print(f"  ⚠️  NVD keyword '{keyword[:40]}' HTTP {response.status_code}: {response.text[:200]}")
                time.sleep(6)
                continue
            data  = response.json()
            vulns = data.get("vulnerabilities", [])

            for item in vulns:
                if stored >= FETCH_LIMIT:
                    break
                cve = item["cve"]
                cve_id = cve["id"]
                if cve_id in seen:
                    continue
                seen.add(cve_id)

                description = next(
                    (d["value"] for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"),
                    ""
                )
                cvss = (cve.get("metrics", {})
                            .get("cvssMetricV31", [{}])[0]
                            .get("cvssData", {})
                            .get("baseScore", "N/A"))

                print(f"  CVE ID:  {cve_id}  CVSS: {cvss}")
                store_document(
                    paper_id        = cve_id,
                    title           = f"NVD — {cve_id}",
                    source          = "NVD",
                    source_type     = "official",
                    confidence_tier = "TIER_1_HIGH",
                    text            = description,
                    abstract        = description,
                    source_url      = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                )
                stored += 1

            time.sleep(6)  # NVD rate limit: 5 req/30 s without API key

        except Exception as e:
            print(f"  ⚠️  NVD keyword '{keyword[:40]}' failed: {e}")

    print(f"  Total NVD entries stored: {stored}")


# ─────────────────────────────────────────────
# TIER 2 — arXiv
# ─────────────────────────────────────────────

def fetch_tier2_arxiv():
    print("\n── TIER 2: arXiv ──")
    import urllib.parse

    queries = [
        "ICS security mitigation OT vulnerability",
        "SCADA industrial control system cyber attack",
        "operational technology cybersecurity defense",
    ]
    stored = 0
    seen   = set()

    for query in queries:
        if stored >= FETCH_LIMIT:
            break
        encoded = urllib.parse.quote(query)
        url     = (
            f"http://export.arxiv.org/api/query"
            f"?search_query=all:{encoded}"
            f"&max_results={FETCH_LIMIT - stored}"
            f"&sortBy=submittedDate&sortOrder=descending"
        )
        try:
            response = requests.get(url, timeout=20)
            feed     = feedparser.parse(response.text)

            for entry in feed.entries:
                if stored >= FETCH_LIMIT:
                    break
                arxiv_id = entry.id.split("/abs/")[-1]
                if arxiv_id in seen:
                    continue
                seen.add(arxiv_id)

                title    = entry.title.replace("\n", " ").strip()
                abstract = entry.summary.replace("\n", " ").strip()
                pdf_url  = entry.id.replace("/abs/", "/pdf/")

                print(f"  [{stored+1}] {title[:70]}...")
                store_document(
                    paper_id        = f"arxiv_{arxiv_id}",
                    title           = title,
                    source          = "arXiv",
                    source_type     = "academic",
                    confidence_tier = "TIER_2_MEDIUM_HIGH",
                    text            = abstract,
                    abstract        = abstract,
                    pdf_url         = pdf_url,
                    source_url      = entry.id
                )
                stored += 1

            time.sleep(1)

        except Exception as e:
            print(f"  ⚠️  arXiv query '{query[:40]}' failed: {e}")

    print(f"  Total arXiv entries stored: {stored}")


# ─────────────────────────────────────────────
# TIER 3 — CISA Incident Reports
# ─────────────────────────────────────────────

def fetch_tier3_cisa_incidents():
    print("\n── TIER 3: CISA Incident Reports ──")

    # Strategy 1: KEV catalog (publicly documented, no auth required)
    kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    # Strategy 2: ICS advisories RSS feed
    rss_url = "https://www.cisa.gov/uscert/ics/advisories/advisories.xml"

    try:
        stored = 0

        # --- Try KEV JSON catalog ---
        try:
            kev_resp = requests.get(kev_url, timeout=15,
                                    headers={"User-Agent": "Mozilla/5.0"})
            kev_resp.raise_for_status()
            kev_data = kev_resp.json()
            vulns    = kev_data.get("vulnerabilities", [])

            # Pick recent ICS-relevant entries
            ics_vulns = [v for v in vulns
                         if any(kw in v.get("product", "").lower()
                                for kw in ["scada", "plc", "ics", "industrial",
                                           "siemens", "rockwell", "schneider",
                                           "honeywell", "abb", "ge digital"])]
            targets = (ics_vulns or vulns)[-FETCH_LIMIT:]  # most recent up to FETCH_LIMIT

            for vuln in targets:
                cve_id  = vuln.get("cveID", "unknown")
                title   = f"CISA KEV — {cve_id}: {vuln.get('vulnerabilityName', '')}"
                content = (
                    f"CVE: {cve_id}\n"
                    f"Vendor: {vuln.get('vendorProject', '')}\n"
                    f"Product: {vuln.get('product', '')}\n"
                    f"Description: {vuln.get('shortDescription', '')}\n"
                    f"Required Action: {vuln.get('requiredAction', '')}\n"
                    f"Due Date: {vuln.get('dueDate', '')}"
                )
                print(f"  KEV: {cve_id} — {vuln.get('vulnerabilityName', '')[:60]}...")
                store_document(
                    paper_id        = f"cisa_kev_{cve_id}",
                    title           = title,
                    source          = "CISA_Incidents",
                    source_type     = "research",
                    confidence_tier = "TIER_3_MEDIUM",
                    text            = content,
                    abstract        = content[:300],
                    source_url      = f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                )
                stored += 1

        except Exception as kev_err:
            print(f"  ⚠️  KEV catalog failed ({kev_err}), trying RSS...")

            # --- Fallback: ICS advisories RSS ---
            feed = feedparser.parse(rss_url)
            for entry in feed.entries[:FETCH_LIMIT]:
                title   = entry.get("title", "CISA Advisory")
                link    = entry.get("link", "")
                summary = BeautifulSoup(
                    entry.get("summary", ""), "html.parser"
                ).get_text(separator=" ", strip=True)
                content = summary[:3000]
                slug    = link.rstrip("/").split("/")[-1] or "unknown"

                print(f"  RSS: {title[:80]}...")
                store_document(
                    paper_id        = f"cisa_{slug}",
                    title           = title,
                    source          = "CISA_Incidents",
                    source_type     = "research",
                    confidence_tier = "TIER_3_MEDIUM",
                    text            = content,
                    abstract        = content[:300],
                    source_url      = link
                )
                stored += 1

        if stored == 0:
            print("  ⚠️  No CISA data retrieved from any source")
        else:
            print(f"  ✅ Stored {stored} CISA entries")

    except Exception as e:
        print(f"  ❌ CISA Incidents failed: {e}")


# ─────────────────────────────────────────────
# TIER 4 — Dragos Blog
# ─────────────────────────────────────────────

def fetch_tier4_dragos_blog():
    print("\n── TIER 4: Dragos Blog ──")
    rss_urls = [
        "https://www.dragos.com/feed/",
        "https://www.claroty.com/feed/",
        "https://www.nozominetworks.com/feed/",
    ]
    stored = 0

    for rss_url in rss_urls:
        if stored >= FETCH_LIMIT:
            break
        try:
            feed   = feedparser.parse(rss_url)
            source = rss_url.split("/")[2].replace("www.", "").split(".")[0].capitalize()

            for entry in feed.entries[:FETCH_LIMIT - stored]:
                title   = entry.get("title", f"{source} Blog Post")
                link    = entry.get("link", "")
                summary = BeautifulSoup(
                    entry.get("summary", ""), "html.parser"
                ).get_text(separator=" ", strip=True)

                if not summary:
                    continue

                print(f"  [{source}] {title[:70]}...")
                store_document(
                    paper_id        = f"blog_{source.lower()}_{hash(link)}",
                    title           = title,
                    source          = f"{source}_Blog",
                    source_type     = "blog",
                    confidence_tier = "TIER_4_LOW_MEDIUM",
                    text            = summary,
                    abstract        = summary[:300],
                    source_url      = link
                )
                stored += 1

        except Exception as e:
            print(f"  ⚠️  {rss_url} failed: {e}")

    print(f"  Total blog entries stored: {stored}")


# ─────────────────────────────────────────────
# TIER 5 — Reddit r/ICS
# ─────────────────────────────────────────────

def fetch_tier5_reddit():
    print("\n── TIER 5: Reddit ──")
    subreddits  = ["ICS", "netsec", "cybersecurity", "SCADA"]
    headers     = {"User-Agent": "CIARA-POC/1.0"}
    security_kw = ["vulnerability", "cve", "patch", "security",
                   "exploit", "mitigation", "firmware", "update",
                   "ics", "scada", "ot", "plc", "industrial"]
    stored = 0
    seen   = set()

    for sub in subreddits:
        if stored >= FETCH_LIMIT:
            break
        url = f"https://www.reddit.com/r/{sub}/new.json?limit={FETCH_LIMIT}"
        try:
            response = requests.get(url, headers=headers, timeout=15)
            data     = response.json()
            posts    = data["data"]["children"]

            for post in posts:
                if stored >= FETCH_LIMIT:
                    break
                post_data = post["data"]
                post_id   = post_data.get("id", "unknown")
                if post_id in seen:
                    continue

                text = (post_data.get("title", "") + " " +
                        post_data.get("selftext", "")).lower()
                if not any(kw in text for kw in security_kw):
                    continue

                seen.add(post_id)
                title   = post_data.get("title", "Reddit Post")
                content = post_data.get("selftext", "") or title
                url_out = f"https://reddit.com{post_data.get('permalink', '')}"
                score   = post_data.get("score", 0)

                print(f"  [r/{sub}] {title[:70]}... (score={score})")
                store_document(
                    paper_id        = f"reddit_{sub.lower()}_{post_id}",
                    title           = title,
                    source          = f"Reddit_r{sub}",
                    source_type     = "community",
                    confidence_tier = "TIER_5_LOW",
                    text            = content,
                    abstract        = content[:300],
                    source_url      = url_out
                )
                stored += 1

            time.sleep(1)  # Reddit rate limit

        except Exception as e:
            print(f"  ⚠️  r/{sub} failed: {e}")

    print(f"  Total Reddit entries stored: {stored}")


# ─────────────────────────────────────────────
# TEST SEARCH
# ─────────────────────────────────────────────

def test_search(query: str = "Siemens S7-1200 firmware patch mitigation",
                vendor: str = None,
                cves: list = None,
                top_k: int = 20,
                similarity_threshold: float = 0.80):
    """
    Hybrid search with 4 layers of filtering:
    1. Metadata filter (vendor + CVE)
    2. Similarity threshold (> 0.80)
    3. Elbow method (drop after big gap)
    4. LLM re-ranking (optional, top 5 only)
    """

    print(f"\n── SEARCH ──")
    print(f"Query:     '{query}'")
    print(f"Vendor:    {vendor or 'any'}")
    print(f"CVEs:      {cves or 'any'}")
    print(f"Threshold: {similarity_threshold}\n")

    # ─────────────────────────────────────────
    # STEP 1 — Embed the query
    # ─────────────────────────────────────────
    embedding = embedder.encode([query])

    # ─────────────────────────────────────────
    # STEP 2 — Metadata filter
    # only chunks matching vendor or CVE
    # ─────────────────────────────────────────
    where_filter = None

    if vendor and cves:
        where_filter = {
            "$or": [
                {"vendors": {"$contains": vendor}},
                {"cves":    {"$contains": cves[0]}}
            ]
        }
    elif vendor:
        where_filter = {"vendors": {"$contains": vendor}}
    elif cves:
        where_filter = {"cves": {"$contains": cves[0]}}

    # ─────────────────────────────────────────
    # STEP 3 — ChromaDB query (fetch top_k=20)
    # If a hard metadata filter returns nothing, fall back to
    # semantic search with the vendor/CVE appended to the query.
    # ─────────────────────────────────────────
    try:
        n = min(top_k, collection.count())
        query_params = {"query_embeddings": embedding, "n_results": n}
        if where_filter:
            query_params["where"] = where_filter

        results = collection.query(**query_params)
        docs    = results["documents"][0]

        if not docs and where_filter:
            # Hard filter matched nothing — retry with semantic search only
            hints = []
            if vendor:
                hints.append(vendor)
            if cves:
                hints.extend(cves)
            augmented   = query + " " + " ".join(hints)
            aug_embed   = embedder.encode([augmented])
            print(f"  ⚠️  Vendor/CVE filter matched 0 chunks — "
                  f"falling back to semantic search (query augmented with: {hints})")
            results = collection.query(
                query_embeddings=aug_embed,
                n_results=n
            )
            docs = results["documents"][0]

        metadatas = results["metadatas"][0]
        distances = results["distances"][0]

    except Exception as e:
        print(f"  ❌ ChromaDB query failed: {e}")
        return []

    if not docs:
        print("  ⚠️  No results found in DB.")
        return []

    # ─────────────────────────────────────────
    # STEP 4 — Convert distance to similarity
    # ─────────────────────────────────────────
    candidates = []
    for doc, meta, dist in zip(docs, metadatas, distances):
        similarity = round(1 - dist, 3)
        candidates.append({
            "text":       doc,
            "metadata":   meta,
            "similarity": similarity
        })

    # ─────────────────────────────────────────
    # STEP 5 — Similarity threshold filter
    # drop anything below 0.80
    # ─────────────────────────────────────────
    before_threshold = len(candidates)
    candidates = [c for c in candidates
                  if c["similarity"] >= similarity_threshold]

    print(f"  After threshold filter:  "
          f"{len(candidates)}/{before_threshold} kept "
          f"(threshold={similarity_threshold})")

    if not candidates:
        print(f"\n  ⚠️  No results above threshold {similarity_threshold}.")
        print(f"  This likely means the query has no relevant content in DB.\n")
        return []

    # ─────────────────────────────────────────
    # STEP 6 — Elbow method
    # drop results after a big similarity gap
    # ─────────────────────────────────────────
    ELBOW_GAP = 0.08

    elbow_cut = len(candidates)  # default: keep all

    for i in range(1, len(candidates)):
        gap = candidates[i-1]["similarity"] - candidates[i]["similarity"]
        if gap >= ELBOW_GAP:
            elbow_cut = i
            print(f"  Elbow detected at position {i} "
                  f"(gap={round(gap, 3)}) — cutting here.")
            break

    candidates = candidates[:elbow_cut]
    print(f"  After elbow method:      {len(candidates)} kept\n")

    # ─────────────────────────────────────────
    # STEP 7 — Print final results
    # ─────────────────────────────────────────
    final = []
    for i, c in enumerate(candidates):
        print(f"  Result {i+1}:")
        print(f"  Similarity: {c['similarity']}")
        print(f"  Source:     {c['metadata'].get('source', 'unknown')} "
              f"({c['metadata'].get('confidence_tier', 'unknown')})")
        print(f"  Doc type:   {c['metadata'].get('doc_type', 'unknown')}")
        print(f"  Text:       {c['text'][:120]}...")
        print()
        final.append(c)

    # ─────────────────────────────────────────
    # STEP 8 — Summary
    # ─────────────────────────────────────────
    if final:
        avg_sim = round(sum(c["similarity"] for c in final) / len(final), 3)
        print(f"  ── Summary ──")
        print(f"  Total results:      {len(final)}")
        print(f"  Avg similarity:     {avg_sim}")
        print(f"  Highest similarity: {final[0]['similarity']}")
        print(f"  Lowest similarity:  {final[-1]['similarity']}")
    else:
        print("  ⚠️  No relevant results found after all filters.")
        print("  Query likely has no meaningful match in DB.")

    return final

# ─────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────

def print_summary():
    print("\n── DB SUMMARY ──")

    # ChromaDB count
    total_chunks = collection.count()
    print(f"  ChromaDB total chunks: {total_chunks}")

    # SQLite count
    cursor.execute("SELECT source_type, COUNT(*) FROM papers GROUP BY source_type")
    rows = cursor.fetchall()
    print("  SQLite papers by source_type:")
    for row in rows:
        print(f"    {row[0]}: {row[1]}")

    # Show all papers
    cursor.execute("SELECT paper_id, title, confidence_tier FROM papers")
    papers = cursor.fetchall()
    print("\n  Papers stored:")
    for p in papers:
        print(f"    [{p[2]}] {p[0]} — {p[1][:60]}...")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

if __name__ == "__main__":

    print("=" * 60)
    print("CIARA Mitigations — POC Collectors")
    print("=" * 60)

    fetch_tier1_nvd()
    time.sleep(2)

    # fetch_tier2_arxiv()
    # time.sleep(2)

    # fetch_tier3_cisa_incidents()
    # time.sleep(2)

    # fetch_tier4_dragos_blog()
    # time.sleep(2)

    # fetch_tier5_reddit()
    # time.sleep(2)

    
    # Test 2 — nonsense query (should return nothing)
    # test_search(
    #     query  = "Siemens S7",
    #     vendor = "Microsoft",
    #     cves   = ["CVE-2018-8406"]
    # )
    
    # # Test 1 — meaningful query
    # test_search(
    #     query  = "Siemens S7-1200 firmware patch CVE-2023-44317",
    #     vendor = "Siemens",
    #     cves   = ["CVE-2023-44317"]
    # )


    # # Test 3 — partial query (no vendor filter)
    # test_search(
    #     query  = "disable remote access protocols OT network",
    #     vendor = "Siemens",
    #     cves   = None,
    #     similarity_threshold = 0.82
    # )
    # print_summary()

    conn.close()
    print("\n✅ POC complete.")