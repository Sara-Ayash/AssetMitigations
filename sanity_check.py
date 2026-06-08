"""
Sanity Check — tests connectivity to every collector source.
Makes one lightweight request per source, prints pass/fail.
Stores nothing in the DB.

Usage:
    source 3.11_venv/bin/activate
    python sanity_check.py
"""

import sys, os
sys.path.insert(0, '.')

import time
import requests
import feedparser
from dotenv import load_dotenv

load_dotenv()

TIMEOUT = 15
HEADERS = {"User-Agent": "CIARA-SanityCheck/1.0"}

OK   = "✅"
WARN = "⚠️ "
FAIL = "❌"

results = []


def check(label: str, fn):
    try:
        msg = fn()
        status = OK
    except WarnException as e:
        msg    = str(e)
        status = WARN
    except Exception as e:
        msg    = str(e)[:120]
        status = FAIL
    results.append((status, label, msg))
    print(f"  {status}  {label:<35} {msg}")


class WarnException(Exception):
    pass


# ─────────────────────────────────────────────────────────────────────────────
# TIER 1 — Official
# ─────────────────────────────────────────────────────────────────────────────

def chk_nvd():
    key = os.getenv("NVD_API_KEY", "")
    h   = {**HEADERS, "apiKey": key} if key else HEADERS
    r   = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                       params={"resultsPerPage": 1}, headers=h, timeout=TIMEOUT)
    r.raise_for_status()
    total = r.json().get("totalResults", 0)
    return f"{total:,} CVEs available {'(with API key)' if key else '(no key — slow)'}"


def chk_cisa_kev():
    r = requests.get(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        headers=HEADERS, timeout=TIMEOUT)
    r.raise_for_status()
    count = len(r.json().get("vulnerabilities", []))
    return f"{count:,} KEV entries"


def chk_epss():
    r = requests.get("https://epss.cyentia.com/epss_scores-current.csv.gz",
                     headers=HEADERS, timeout=TIMEOUT, stream=True)
    r.raise_for_status()
    size = int(r.headers.get("Content-Length", 0)) // 1024
    return f"CSV available ({size:,} KB)"


def chk_attck_ics():
    r = requests.get(
        "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json",
        headers=HEADERS, timeout=TIMEOUT)
    r.raise_for_status()
    count = len(r.json().get("objects", []))
    return f"{count:,} STIX objects"


def chk_d3fend():
    r = requests.get(
        "https://d3fend.mitre.org/api/technique/d3f:DefensiveTechnique.json",
        headers={**HEADERS, "Accept": "application/json"}, timeout=TIMEOUT)
    r.raise_for_status()
    count = len(r.json().get("techniques", []))
    return f"{count} defensive techniques"


def chk_vendor_rss():
    feeds = {
        "Siemens":    "https://cert-portal.siemens.com/productcert/rss/news.atom",
        "Schneider":  "https://www.se.com/us/en/work/support/cybersecurity/security-notifications.jsp/rss",
        "Rockwell":   "https://www.rockwellautomation.com/en-us/support/advisory.html/rss",
        "Honeywell":  "https://www.honeywell.com/content/honeywellbt/us/en/support/product-security.html/rss",
        "ABB":        "https://search.abb.com/library/Download.aspx?Action=Launch&DocumentID=9AKK107680A7762&LanguageCode=en&DocumentPartId=&Action=Launch/rss",
    }
    ok, fail = [], []
    for vendor, url in feeds.items():
        try:
            feed = feedparser.parse(url)
            if feed.entries:
                ok.append(f"{vendor}({len(feed.entries)})")
            else:
                fail.append(vendor)
        except Exception:
            fail.append(vendor)
    msg = f"OK: {', '.join(ok)}" if ok else ""
    if fail:
        msg += f"  |  No feed: {', '.join(fail)}"
    if not ok:
        raise WarnException(f"No vendor RSS feeds accessible: {', '.join(fail)}")
    return msg


# ─────────────────────────────────────────────────────────────────────────────
# TIER 2 — Academic
# ─────────────────────────────────────────────────────────────────────────────

def chk_arxiv():
    import urllib.parse
    q   = urllib.parse.quote("ICS OT security")
    r   = requests.get(
        f"http://export.arxiv.org/api/query?search_query=all:{q}&max_results=1",
        timeout=TIMEOUT)
    r.raise_for_status()
    feed = feedparser.parse(r.text)
    if not feed.entries:
        raise WarnException("No results returned")
    return f"Sample: {feed.entries[0].title[:60]}..."


def chk_semantic_scholar():
    r = requests.get(
        "https://api.semanticscholar.org/graph/v1/paper/search",
        headers=HEADERS,
        params={"query": "ICS OT security", "limit": 1, "fields": "title"},
        timeout=TIMEOUT)
    r.raise_for_status()
    items = r.json().get("data", [])
    if not items:
        raise WarnException("No results")
    return f"Sample: {items[0].get('title','')[:60]}..."


def chk_core():
    key = os.getenv("CORE_API_KEY", "")
    if not key:
        raise WarnException("CORE_API_KEY not set — add to .env")
    r = requests.get(
        "https://api.core.ac.uk/v3/search/works",
        headers={"Authorization": f"Bearer {key}", **HEADERS},
        params={"q": "ICS security", "limit": 1},
        timeout=TIMEOUT)
    if r.status_code == 401:
        raise WarnException("CORE_API_KEY invalid")
    r.raise_for_status()
    items = r.json().get("results", [])
    return f"Sample: {items[0].get('title','')[:60]}..." if items else "Connected (0 results)"


def chk_ieee():
    key = os.getenv("IEEE_API_KEY", "")
    if not key:
        raise WarnException("IEEE_API_KEY not set — add to .env")
    r = requests.get(
        "https://ieeexploreapi.ieee.org/api/v1/search/articles",
        headers=HEADERS,
        params={"apikey": key, "querytext": "ICS security", "max_records": 1},
        timeout=TIMEOUT)
    if r.status_code == 401:
        raise WarnException("IEEE_API_KEY invalid")
    r.raise_for_status()
    items = r.json().get("articles", [])
    return f"Sample: {items[0].get('title','')[:60]}..." if items else "Connected (0 results)"


# ─────────────────────────────────────────────────────────────────────────────
# TIER 3 — Research Reports
# ─────────────────────────────────────────────────────────────────────────────

def chk_cisa_incidents():
    feed = feedparser.parse("https://www.cisa.gov/uscert/ics/advisories/advisories.xml")
    if not feed.entries:
        raise Exception("No entries in RSS feed")
    return f"{len(feed.entries)} advisories in feed"


def chk_mandiant():
    r = requests.get("https://www.mandiant.com/resources/reports",
                     headers=HEADERS, timeout=TIMEOUT)
    r.raise_for_status()
    return f"Page accessible ({len(r.text):,} bytes)"


def chk_crowdstrike():
    r = requests.get("https://www.crowdstrike.com/resources/reports/",
                     headers=HEADERS, timeout=TIMEOUT)
    r.raise_for_status()
    return f"Page accessible ({len(r.text):,} bytes)"


def _check_pdf_url(label, url):
    r = requests.head(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
    ct = r.headers.get("Content-Type", "")
    if r.status_code == 200 and "pdf" in ct:
        return f"PDF accessible"
    elif r.status_code in (301, 302, 303):
        raise WarnException(f"Redirect (login required) — place PDF in data/reports/")
    else:
        raise WarnException(f"HTTP {r.status_code} — place PDF in data/reports/")


def chk_dragos_report():
    return _check_pdf_url("Dragos",
        "https://hub.dragos.com/hubfs/Year-In-Review/2023/Dragos-Year-In-Review-Report-2023.pdf")


def chk_claroty_report():
    return _check_pdf_url("Claroty",
        "https://claroty.com/resources/research/2023-state-of-xiot-security-report")


def chk_nozomi_report():
    return _check_pdf_url("Nozomi",
        "https://www.nozominetworks.com/resources/ot-iot-security-report")


def chk_forescout_report():
    return _check_pdf_url("Forescout",
        "https://www.forescout.com/resources/riskiest-connected-devices-report-2023/")


# ─────────────────────────────────────────────────────────────────────────────
# TIER 4 — Blogs
# ─────────────────────────────────────────────────────────────────────────────

def _check_rss(label, url):
    feed = feedparser.parse(url)
    if not feed.entries:
        raise WarnException(f"No entries (URL may have changed)")
    return f"{len(feed.entries)} posts | Latest: {feed.entries[0].get('title','')[:50]}..."


def chk_dragos_blog():    return _check_rss("Dragos Blog",    "https://www.dragos.com/feed/")
def chk_claroty_blog():   return _check_rss("Claroty Blog",   "https://claroty.com/feed/")
def chk_nozomi_blog():    return _check_rss("Nozomi Blog",    "https://www.nozominetworks.com/feed/")
def chk_sans_ics():       return _check_rss("SANS ICS",       "https://isc.sans.edu/rssfeed_full.xml")
def chk_forescout_blog(): return _check_rss("Forescout Blog", "https://www.forescout.com/research-labs/feed/")


# ─────────────────────────────────────────────────────────────────────────────
# TIER 5 — Community
# ─────────────────────────────────────────────────────────────────────────────

def chk_reddit():
    r = requests.get("https://www.reddit.com/r/ICS/new.json?limit=1",
                     headers=HEADERS, timeout=TIMEOUT)
    if r.status_code == 403:
        raise WarnException("Reddit blocked anonymous access — REDDIT_CLIENT_ID needed")
    r.raise_for_status()
    posts = r.json().get("data", {}).get("children", [])
    return f"r/ICS accessible | Latest: {posts[0]['data']['title'][:50]}..." if posts else "Accessible (0 posts)"


def chk_github():
    r = requests.get(
        "https://api.github.com/repos/secdev/scapy/issues",
        headers={**HEADERS, "Accept": "application/vnd.github+json"},
        params={"state": "all", "per_page": 1},
        timeout=TIMEOUT)
    r.raise_for_status()
    remaining = r.headers.get("X-RateLimit-Remaining", "?")
    return f"GitHub API OK | Rate limit remaining: {remaining}"


def chk_stack_exchange():
    r = requests.get(
        "https://api.stackexchange.com/2.3/questions",
        headers=HEADERS,
        params={"site": "security", "tagged": "ics", "pagesize": 1, "filter": "default"},
        timeout=TIMEOUT)
    r.raise_for_status()
    total = r.json().get("total", 0)
    return f"{total:,} ICS-tagged questions on Security SE"


def chk_vendor_forums():
    results = []
    for vendor, url in [
        ("Siemens",   "https://support.industry.siemens.com/tf/ww/en/"),
        ("Rockwell",  "https://rockwellautomation.custhelp.com/"),
        ("Schneider", "https://community.se.com/"),
    ]:
        try:
            r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
            if r.ok:
                results.append(f"{vendor}✅")
            else:
                results.append(f"{vendor}({r.status_code})")
        except Exception:
            results.append(f"{vendor}❌")
    return " | ".join(results)


# ─────────────────────────────────────────────────────────────────────────────
# RUN ALL
# ─────────────────────────────────────────────────────────────────────────────

print("=" * 70)
print("CIARA Collectors — Sanity Check")
print("=" * 70)

print("\n── TIER 1: Official ──")
check("NVD",                chk_nvd)
check("CISA KEV",           chk_cisa_kev)
check("EPSS",               chk_epss)
check("ATT&CK ICS",         chk_attck_ics)
check("D3FEND",             chk_d3fend)
check("Vendor RSS",         chk_vendor_rss)

print("\n── TIER 2: Academic ──")
check("arXiv",              chk_arxiv)
check("Semantic Scholar",   chk_semantic_scholar)
check("CORE API",           chk_core)
check("IEEE Xplore",        chk_ieee)

print("\n── TIER 3: Research Reports ──")
check("CISA Incidents RSS", chk_cisa_incidents)
check("Mandiant Reports",   chk_mandiant)
check("CrowdStrike Reports",chk_crowdstrike)
check("Dragos Report PDF",  chk_dragos_report)
check("Claroty Report PDF", chk_claroty_report)
check("Nozomi Report PDF",  chk_nozomi_report)
check("Forescout Report PDF",chk_forescout_report)

print("\n── TIER 4: Blogs ──")
check("Dragos Blog",        chk_dragos_blog)
check("Claroty Blog",       chk_claroty_blog)
check("Nozomi Blog",        chk_nozomi_blog)
check("SANS ICS",           chk_sans_ics)
check("Forescout Blog",     chk_forescout_blog)

print("\n── TIER 5: Community ──")
check("Reddit r/ICS",       chk_reddit)
check("GitHub API",         chk_github)
check("Stack Exchange",     chk_stack_exchange)
check("Vendor Forums",      chk_vendor_forums)

# ── Summary ──────────────────────────────────────────────────────────────────
ok   = sum(1 for s, _, _ in results if s == OK)
warn = sum(1 for s, _, _ in results if s == WARN)
fail = sum(1 for s, _, _ in results if s == FAIL)

print("\n" + "=" * 70)
print(f"  ✅ {ok} OK   ⚠️  {warn} warnings   ❌ {fail} failed")
if warn or fail:
    print()
    for s, label, msg in results:
        if s != OK:
            print(f"  {s}  {label}: {msg}")
print("=" * 70)
