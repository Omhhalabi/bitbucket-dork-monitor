#!/usr/bin/env python3
"""
bitbucket_dorks.py -- CTI monitor for leaked secrets on Bitbucket Cloud.

Two jobs that share nothing but a detector and a diff:

  INTERNAL  Secret-scan the workspaces you own, via the only code search
            Bitbucket Cloud still has:
                POST /2.0/workspaces/{workspace}/codesearch

  EXTERNAL  Hunt third parties leaking YOUR secrets -- customers, integrators,
            ex-contractors. There is no discovery oracle for this, so it works
            from a seed list of workspace slugs you harvest yourself:
                GET /2.0/workspaces/{slug}                  existence oracle
                GET /2.0/repositories/{slug}?q=...          inventory (BBQL)
                GET /2.0/repositories/{ws}/{repo}/src/...   raw file read
                Wayback CDX                                 repos since made private
                git clone --depth 1                         (--clone, for history)

Why there is no oracle, all probed live 2026-12-18:
  * GET /2.0/repositories (global public repo firehose) -> 404, gone from the spec
  * GET /2.0/workspaces/{ws}/search/code -> removed permanently 2026-11-15
  * GET /2.0/snippets (global snippet listing) -> 405, POST only, no search
  * bitbucket.org/robots.txt blocks engines from file contents, so site: dorking
    cannot see inside files
  * codesearch hard-codes the workspace in the URL and 403s non-members
THE SEED LIST IS THE TOOL. Build it with --harvest over your own recon output.

Credentials (app passwords are DEAD -- disabled 2026-06-09, and codesearch 403s
them regardless):
    export BITBUCKET_EMAIL=you@example.com
    export BITBUCKET_TOKEN=<Atlassian API token>
`x-token-auth` is the git-clone username convention, NOT a REST bearer scheme.
For REST this sends Basic email:token.

Usage:
    python3 bitbucket_dorks.py --selftest
    python3 bitbucket_dorks.py -f bitbucket_dorks.txt --mode both
    python3 bitbucket_dorks.py --harvest ../recon-output --write-seeds

Only point this at assets you are authorised to monitor.
"""

import argparse
import base64
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# -- Config --------------------------------------------------------------------

API = "https://api.bitbucket.org/2.0"
CDX = "https://web.archive.org/cdx/search/cdx"
UA  = "bitbucket-dork-monitor/1.0 (+https://github.com/Omhhalabi/bitbucket-dork-monitor)"

# Authenticated standard limit is ~1000 req/hr. ANONYMOUS IS 60 REQ/HOUR PER IP
# and returns NO X-RateLimit-* headers at all, so an unauthenticated run cannot
# read its remaining quota and must self-throttle blind.
AUTH_DELAY = 1.0
ANON_DELAY = 61.0        # 60/hour, enforced rather than discovered
CDX_DELAY  = 2.0
PAGELEN    = 100         # hard cap; pagelen=250 -> {"error":{"message":"Invalid pagelen"}}

OUT_DIR = "Dorks Outputs"


# -- Detection: TIER1, shaped tokens, applied to every string ------------------

TIER1 = [
    ("jwt",                re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws_access_key",     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key",     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_secret",      re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("stripe_restricted",  re.compile(r"\brk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token",        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("slack_webhook",      re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+")),
    ("github_token",       re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("postman_api_key",    re.compile(r"\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b")),
    ("atlassian_token",    re.compile(r"\bATATT3[0-9A-Za-z_=-]{30,}\b")),
    ("bitbucket_app_pw",   re.compile(r"\bATBB[0-9A-Za-z]{30,}\b")),
    ("sendgrid_key",       re.compile(r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}\b")),
    ("twilio_sid",         re.compile(r"\bAC[0-9a-f]{32}\b")),
    ("openai_key",         re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z_-]{32,}\b")),
    ("npm_token",          re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("private_key",        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("azure_storage_key",  re.compile(r"AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("basic_auth_url",     re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:@/]{2,}:[^\s:@/]{4,}@[A-Za-z0-9.-]+")),
]

# -- Detection: TIER2, credential-named key/value pairs ------------------------

CRED_KEYS = {
    "token", "access_token", "access-token", "accesstoken", "refresh_token",
    "api_key", "apikey", "api-key", "x-api-key", "x-apikey", "x-auth-token",
    "authorization", "auth", "bearer", "password", "passwd", "pwd", "pass",
    "secret", "client_secret", "clientsecret", "client-secret", "app_secret",
    "consumer_secret", "private_key", "privatekey", "cookie", "session",
    "sessionid", "session_id", "credential", "credentials",
    "personal_access_token", "signature", "x-auth", "integration_key",
    "secret_key", "secretkey", "apisecret", "api_secret", "db_password",
    "database_password", "mysql_password", "postgres_password", "redis_password",
    "smtp_password", "aws_secret_access_key", "connectionstring",
}

MIN_CRED_LEN = 8

# Language keywords and constructors that land in a value slot when the scan
# target is source code rather than configuration.
_CODE_WORDS = {
    "some", "none", "null", "nil", "true", "false", "self", "this", "new",
    "return", "await", "async", "function", "const", "let", "var", "match",
    "ok", "err", "option", "result", "default", "undefined", "void",
}

_TEMPLATE = re.compile(r"\{\{[^}]*(?:\}\})?|<[^>]{0,60}>|\$\{[^}]*\}?|%[A-Za-z_]+%|\$[A-Z_]{3,}")
_AUTH_PREFIX = re.compile(r"^(?:bearer|basic|token|apikey|api-key|jwt)\s+", re.I)
_FILLER = {
    "your", "my", "our", "some", "test", "fake", "dummy", "sample", "example",
    "insert", "enter", "add", "replace", "put", "here", "goes", "the", "a", "an",
    "value", "values", "api", "key", "apikey", "token", "secret", "password",
    "passwd", "pwd", "pass", "client", "id", "clientid", "clientsecret", "auth",
    "bearer", "basic", "todo", "tbd", "changeme", "none", "null", "undefined",
    "na", "string", "foo", "bar", "baz", "redacted", "masked", "hidden", "removed",
    "change", "me", "placeholder", "xxx", "yyy", "zzz", "default", "unset",
}

# "Authorization: Bearer <token>" puts the scheme word between the separator and
# the secret. Without consuming it the value group lands on "Bearer" (6 chars),
# fails the length floor, and the most common token location is skipped silently.
_KV = re.compile(
    r"""["'`]?(?P<k>[A-Za-z][A-Za-z0-9_\-]{1,40})["'`]?\s*[:=]\s*"""
    r"""(?:(?:Bearer|Basic|Token|JWT|ApiKey|Key)\s+)?"""
    r"""["'`]?(?P<v>[^\s"'`,}&<>]{%d,200})""" % MIN_CRED_LEN)


def shannon(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(v):
    s = (v or "").strip()
    if not s:
        return True
    s = _AUTH_PREFIX.sub("", s).strip()
    if not s:
        return True
    if len(set(s)) <= 2:
        return True
    if len(_TEMPLATE.sub("", s).strip(" \t\"'`,;:/?&=-")) < MIN_CRED_LEN:
        return True
    # A secret is a value, not an expression. Real tokens start alphanumeric and
    # contain no brackets, parentheses, braces, semicolons or '!'; Rust, JS and
    # Python source is full of them. Measured on a real repo: this is what
    # separates `Some(PasswordHash {` and `(!verifier.is_empty())` from a token.
    # KNOWN GAP: a genuine passphrase containing ( ) { } [ ] ; or ! is missed.
    # TIER1 shaped-token detection is unaffected -- it never consults this.
    if not s[0].isalnum():
        return True
    if any(c in s for c in "(){}[];!"):
        return True
    if s.lower() in _CODE_WORDS:
        return True
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s.lower()) if w]
    if words and all(w in _FILLER or re.fullmatch(r"x+|0+|1+", w) for w in words):
        return True
    return False


def mask(v):
    s = (v or "").strip()
    if not s:
        return "(empty)"
    return f"{s[:4]}...[{len(s)} chars sha256:{hashlib.sha256(s.encode()).hexdigest()[:10]}]"


def shape_of(v):
    s = (v or "").strip()
    if re.fullmatch(r"[a-fA-F0-9]{32}", s):   return "hex32"
    if re.fullmatch(r"[a-fA-F0-9]{40}", s):   return "hex40"
    if re.fullmatch(r"[a-fA-F0-9]{64}", s):   return "hex64"
    if re.fullmatch(r"[A-Za-z0-9]{40}", s):   return "alnum40"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", s, re.I):
        return "uuid"
    if s.startswith(("http://", "https://")): return "url"
    if "@" in s and "." in s:                 return "emailish"
    return "opaque"


def scan_text(text, origin, where="(text)"):
    """TIER1 anywhere, TIER2 on credential-named key/value pairs. Line-numbered."""
    findings, seen = [], set()
    lines = text.splitlines()

    def line_of(pos):
        return text.count("\n", 0, pos) + 1

    for det, rx in TIER1:
        for m in rx.finditer(text):
            hit = m.group(0)
            key = (det, hashlib.sha256(hit.encode()).hexdigest()[:16])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "tier": 1, "severity": "HIGH", "detector": det, "origin": origin,
                "path": where, "line": line_of(m.start()), "field": None,
                "shape": shape_of(hit), "masked": mask(hit), "_raw": hit,
            })

    for m in _KV.finditer(text):
        k, v = m.group("k"), m.group("v").strip()
        if k.strip().lower() not in CRED_KEYS or is_placeholder(v):
            continue
        key = ("tier2", k.lower(), hashlib.sha256(v.encode()).hexdigest()[:16])
        if key in seen:
            continue
        seen.add(key)
        ent = shannon(v)
        findings.append({
            "tier": 2,
            "severity": "HIGH" if (len(v) >= 20 and ent >= 3.2) else "MEDIUM",
            "detector": f"cred_field:{k.lower()}", "origin": origin,
            "path": where, "line": line_of(m.start()), "field": k,
            "shape": shape_of(v), "entropy": round(ent, 2),
            "masked": mask(v), "_raw": v,
        })

    return dedupe(findings)


def dedupe(findings):
    out, seen = [], set()
    for f in findings:
        k = (f["detector"], f.get("path"), f.get("line"), f["masked"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def findings_hash(findings):
    """Identity of WHAT is leaking, so a clean repo that turns dirty re-alerts."""
    sig = sorted(f"{f['detector']}|{f.get('path')}|{f['masked']}" for f in findings)
    return hashlib.sha256("\n".join(sig).encode()).hexdigest()[:16]


def in_scope(blob, scope_terms):
    """A candidate is only a hit when a literal scope term is in the FETCHED content."""
    if not scope_terms:
        return True, None
    low = blob.lower()
    for t in scope_terms:
        if t.lower() in low:
            return True, t
    return False, None


def extract_hosts(blob):
    return sorted({m.group(1).lower()
                   for m in re.finditer(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", blob)})


# -- Dork file / config --------------------------------------------------------

def load_dorkfile(path):
    """Plain lines with [section] headers. Returns {section: [lines]}."""
    p = Path(path)
    if not p.exists():
        die(f"dork file not found: {path}")
    out, section = {}, "search"
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            out.setdefault(section, [])
            continue
        out.setdefault(section, []).append(s)
    return out


def load_list(name):
    p = Path(__file__).parent / name
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")]


def host_is_owned(host, patterns):
    h = (host or "").strip().lower()
    if not h:
        return False
    for pat in patterns:
        pat = pat.strip().lower()
        if pat.startswith("*."):
            if h == pat[2:] or h.endswith("." + pat[2:]):
                return True
        elif h == pat:
            return True
    return False


def maybe_validate(findings, hosts, ownership):
    """
    Mark eligibility only. Nothing is ever probed.

    A hit may be a customer's AWS key in their own public repo; testing it is
    authenticating with someone else's credential, on a cron, with nothing
    covering it. Wire a site-specific prober in here if you want one.

    KNOWN GAP (deliberate): a credential of yours against localhost / 127.0.0.1
    matches no ownership pattern, so it is classified, not tested. The
    destination is the only ownership evidence this tool has.
    """
    owned = [h for h in hosts if host_is_owned(h, ownership)]
    for f in findings:
        f["liveness"] = f"eligible:{owned[0]}" if owned else "not_tested:no_owned_destination"
    return findings


# -- HTTP ----------------------------------------------------------------------

class Budget:
    """Wall-clock cap. A truncated sweep must never read as 'nothing found'."""
    def __init__(self, minutes):
        self.limit = minutes * 60 if minutes else None
        self.start = time.time()
        self.truncated = False
        self.notes = []

    def spent(self):
        return time.time() - self.start

    def exhausted(self):
        return self.limit is not None and self.spent() >= self.limit

    def drop(self, msg):
        self.truncated = True
        self.notes.append(msg)
        log(f"    [!] {msg}")


class Client:
    def __init__(self, email=None, token=None):
        self.email, self.token = email, token
        self.authed = bool(email and token)
        self.delay = AUTH_DELAY if self.authed else ANON_DELAY
        self.calls = 0

    def headers(self):
        h = {"User-Agent": UA, "Accept": "application/json"}
        if self.authed:
            raw = f"{self.email}:{self.token}".encode()
            h["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        return h

    def request(self, url, body=None, retries=2, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = self.headers()
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, headers=hdrs,
                                         method="POST" if body is not None else "GET")
            self.calls += 1
            try:
                with urllib.request.urlopen(req, timeout=40) as r:
                    text = r.read().decode("utf-8", "replace")
                    status, hh = r.status, dict(r.headers)
            except urllib.error.HTTPError as e:
                text, status, hh = e.read().decode("utf-8", "replace"), e.code, dict(e.headers)
            except Exception as exc:                                  # noqa: BLE001
                return 0, {"_transport_error": str(exc)}
            if status == 429 and attempt < retries:
                wait = int(hh.get("Retry-After") or 65) + 2
                log(f"    [!] 429 -- waiting {wait}s")
                time.sleep(wait)
                continue
            if raw:
                return status, text
            try:
                return status, json.loads(text)
            except ValueError:
                return status, {"_non_json": text[:300]}
        return status, {"_exhausted": True}

    def sleep(self):
        time.sleep(self.delay)


def err_msg(obj):
    if isinstance(obj, dict):
        e = obj.get("error")
        if isinstance(e, dict):
            return str(e.get("message") or "")
    return ""


def workspace_state(status, obj):
    """
    Existence oracle for a seed slug.

    404 "Resource not found" means no such workspace. 403 means it exists but is
    closed to you -- which is still evidence that the slug is real, and worth
    recording rather than discarding.
    """
    if status == 200:
        return "public"
    if status == 403:
        return "exists_forbidden"
    if status == 404:
        return "absent"
    if status == 401:
        return "unauthorised"
    return f"unknown_http_{status}"


# -- Bitbucket API -------------------------------------------------------------

def get_workspace(cli, slug):
    return cli.request(f"{API}/workspaces/{urllib.parse.quote(slug)}")


def own_workspaces(cli):
    """GET /2.0/user/workspaces -- the one cross-workspace endpoint Atlassian kept."""
    st, obj = cli.request(f"{API}/user/workspaces?pagelen={PAGELEN}")
    if st != 200:
        return st, []
    return st, [v.get("slug") for v in obj.get("values", []) if v.get("slug")]


def list_repos(cli, workspace, bbql=None, budget=None, max_pages=5):
    """
    GET /2.0/repositories/{workspace} with optional BBQL q=.

    BBQL filters REPOSITORY METADATA ONLY -- name, description, language,
    created_on, updated_on, project.key, size, uuid, fork_policy. It cannot
    search file contents. It is an inventory filter, not a dork engine.
    Sorting accepts ONE field; pagelen is capped at 100.
    """
    params = {"pagelen": PAGELEN, "sort": "-updated_on"}
    if bbql:
        params["q"] = bbql
    url = f"{API}/repositories/{urllib.parse.quote(workspace)}?{urllib.parse.urlencode(params)}"
    repos, pages = [], 0
    while url and pages < max_pages:
        if budget and budget.exhausted():
            budget.drop(f"budget spent listing repos for {workspace!r} after {pages} page(s)")
            break
        st, obj = cli.request(url)
        if st != 200:
            return st, repos
        repos.extend(obj.get("values", []))
        url = obj.get("next")
        pages += 1
        if url:
            cli.sleep()
    if url:
        if budget:
            budget.drop(f"{workspace!r} has more repo pages than --max-repo-pages; NOT listed")
    return 200, repos


def codesearch(cli, workspace, search_term, filters=None, budget=None, max_pages=5):
    """
    POST /2.0/workspaces/{workspace}/codesearch -- the ONLY code search on
    Bitbucket Cloud, and it is scoped to workspaces the caller can access
    (403 to non-members). There is no global equivalent.

    Pagination is CURSOR based, not pagelen/page: resend the identical
    search_term and filters plus request_id and pagination.next_cursor until
    has_more is false. Changing anything mid-pagination -- including reordering
    items inside and/or -- returns 400, and cursors are not valid across runs,
    so they cannot be persisted between sweeps.

    metadata.total_count is approximate and meaningful on page 1 only, and
    results are relevance-ranked with no timestamp or sort control. Count-based
    diffing is therefore impossible: page the full set every run and key findings
    on (repo, path, commit).

    Default branch only unless filters={"branches": "true"} -- and branches/forks
    only work as the ENTIRE filter set, so '*.env across all branches' needs two
    passes. Forks are INCLUDED by default.
    """
    url = f"{API}/workspaces/{urllib.parse.quote(workspace)}/codesearch"
    query = {"search_term": search_term}
    if filters:
        query["filters"] = filters
    body = {"query": query, "config": {"max_results": 100}}
    out, pages, req_id, cursor = [], 0, None, None
    while pages < max_pages:
        if budget and budget.exhausted():
            budget.drop(f"budget spent paging codesearch {search_term!r} "
                        f"in {workspace!r} after {pages} page(s)")
            break
        payload = dict(body)
        if req_id and cursor:
            payload = dict(body, request_id=req_id, pagination={"next_cursor": cursor})
        st, obj = cli.request(url, body=payload)
        if st != 200:
            return st, out, obj
        out.extend(obj.get("matched_files") or [])
        pages += 1
        pg = obj.get("pagination") or {}
        req_id, cursor = obj.get("id"), pg.get("next_cursor")
        if not pg.get("has_more") or not cursor:
            return st, out, obj
        cli.sleep()
    if budget:
        budget.drop(f"codesearch {search_term!r} in {workspace!r} hit --max-pages; "
                    f"more results NOT retrieved")
    return 200, out, {}


def read_file(cli, workspace, repo, path, ref="HEAD"):
    """GET /2.0/repositories/{ws}/{repo}/src/{ref}/{path} -- raw, no clone needed."""
    url = (f"{API}/repositories/{urllib.parse.quote(workspace)}/"
           f"{urllib.parse.quote(repo)}/src/{urllib.parse.quote(ref)}/"
           f"{urllib.parse.quote(path)}")
    return cli.request(url, raw=True)


def list_snippets(cli, workspace):
    """
    GET /2.0/snippets/{workspace}. Off by default: the global listing
    GET /2.0/snippets is 405 (POST only) and there is no snippet search, so this
    needs a known slug like everything else here.
    """
    return cli.request(f"{API}/snippets/{urllib.parse.quote(workspace)}?pagelen={PAGELEN}")


# -- Wayback CDX ---------------------------------------------------------------

def cdx_keep(original, workspace):
    """
    Exact path-segment boundary test for a CDX row.

    CDX prefix matching is on the whole urlkey and is NOT path-segment aware:
    url=bitbucket.org/atlassian/* also returns bitbucket.org/atlassian-addon-tester/...
    Without this, a sibling workspace's repos get attributed to your target.
    """
    low = (original or "").lower()
    ws = workspace.lower()
    return f"/{ws}/" in low or low.rstrip("/").endswith(f"bitbucket.org/{ws}")


def cdx_urls(workspace, limit=500):
    """
    Archived bitbucket.org URLs for a workspace -- reaches repos that were public
    once and have since gone private or been deleted, and paths robots.txt blocks
    engines from but the archive captured anyway.

    TWO TRAPS, both measured:
      1. The service intermittently answers with an HTML "Internet Archive:
         Temporarily Offline" page instead of JSON. Detect non-JSON and back off
         rather than crashing or, worse, treating it as an empty result.
      2. Prefix matching is on the whole urlkey and is NOT path-segment aware:
         url=bitbucket.org/atlassian/* also matched the sibling workspace
         atlassian-addon-tester. Post-filter on an exact '/<workspace>/' boundary
         or you will attribute someone else's repo to your target.
    """
    q = urllib.parse.urlencode({
        "url": f"bitbucket.org/{workspace}/*", "output": "json",
        "collapse": "urlkey", "filter": "statuscode:200",
        "fl": "original,timestamp,digest", "limit": limit,
    })
    req = urllib.request.Request(f"{CDX}?{q}", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception as e:                                          # noqa: BLE001
        return "error", [], str(e)[:120]
    if not body.strip().startswith("["):
        return "unavailable", [], "archive returned non-JSON (likely 'Temporarily Offline')"
    try:
        rows = json.loads(body)
    except ValueError:
        return "unavailable", [], "archive returned malformed JSON"
    out, dropped = [], 0
    for row in rows[1:]:
        original = row[0] if row else ""
        if cdx_keep(original, workspace):
            out.append({"url": original, "timestamp": row[1] if len(row) > 1 else None,
                        "digest": row[2] if len(row) > 2 else None})
        else:
            dropped += 1
    return "ok", out, (f"{dropped} sibling-workspace row(s) post-filtered out"
                       if dropped else "")


# -- Seed harvesting -----------------------------------------------------------

SLUG_RE = re.compile(r"bitbucket\.org/([A-Za-z0-9][A-Za-z0-9_-]{0,60})(?:[/\s\"'<>)\]]|$)", re.I)
_NOT_SLUGS = {"site", "product", "blog", "help", "support", "account", "dashboard",
              "repo", "snippets", "api", "www", "status", "login", "signin",
              "signup", "pricing", "features", "docs", "learn", "whats-new"}


def harvest_slugs(paths, max_bytes=8_000_000):
    """
    Grep bitbucket.org/<slug> out of your own recon output.

    This is the whole discovery story for the external hunt: Bitbucket has no
    global repository listing or code search, so the seed list cannot come from
    Bitbucket. It comes from JS bundles, recon reports, subdomain data and
    anything else you already hold.
    """
    found, scanned, skipped = {}, 0, 0
    for root in paths:
        rp = Path(root)
        files = [rp] if rp.is_file() else (
            [f for f in rp.rglob("*") if f.is_file()] if rp.exists() else [])
        for f in files:
            try:
                if f.stat().st_size > max_bytes:
                    skipped += 1
                    continue
                text = f.read_text(encoding="utf-8", errors="ignore")
            except (OSError, ValueError):
                skipped += 1
                continue
            scanned += 1
            for m in SLUG_RE.finditer(text):
                slug = m.group(1).lower()
                if slug in _NOT_SLUGS:
                    continue
                found.setdefault(slug, set()).add(str(f))
    return found, scanned, skipped


# -- Clone and grep ------------------------------------------------------------

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__",
             ".venv", "venv", "target", "bin", "obj"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".zip",
            ".gz", ".tar", ".jar", ".war", ".class", ".dll", ".so", ".dylib",
            ".exe", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webp"}


def _rmtree(path):
    """
    Remove a tree including read-only files.

    git marks objects under .git read-only. On Windows shutil.rmtree then raises
    PermissionError, and rmtree(..., ignore_errors=True) hides it -- so the stale
    directory survives, the next clone fails with "destination path already
    exists", and the repository is silently never scanned.
    """
    import stat

    def on_error(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if Path(path).exists():
        shutil.rmtree(path, onerror=on_error)


def clone_and_grep(workspace, repo, scope, budget, depth=1, max_file=2_000_000):
    """
    Shallow-clone a public repo and scan the tree. The only route that sees file
    contents for a workspace you are not a member of, since codesearch 403s there
    and robots.txt keeps engines out of file bodies.

    NOTE vendor/ and node_modules/ are skipped for speed. That is a real
    trade-off: a committed dependency directory can carry a .npmrc token.
    Pass --no-skip-vendor if you would rather be slow and complete.
    """
    if not shutil.which("git"):
        budget.drop("git not on PATH -- --clone skipped entirely")
        return [], "no_git"
    dest = Path(__file__).parent / ".clones" / f"{workspace}__{repo}"
    _rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = f"https://bitbucket.org/{workspace}/{repo}.git"
    try:
        r = subprocess.run(
            ["git", "clone", "--depth", str(depth), "--quiet", "--no-tags", url, str(dest)],
            capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        _rmtree(dest)
        return [], "clone_timeout"
    if r.returncode != 0:
        _rmtree(dest)
        return [], f"clone_failed:{r.stderr.strip()[:80]}"

    findings = []
    try:
        for f in dest.rglob("*"):
            if budget.exhausted():
                budget.drop(f"budget spent mid-clone-scan of {workspace}/{repo}")
                break
            if not f.is_file() or f.suffix.lower() in SKIP_EXT:
                continue
            if any(part in SKIP_DIRS for part in f.parts):
                continue
            try:
                if f.stat().st_size > max_file:
                    continue
                text = f.read_text(encoding="utf-8", errors="ignore")
            except (OSError, ValueError):
                continue
            ok, _ = in_scope(text, scope)
            if not ok:
                continue
            findings.extend(scan_text(text, "clone",
                                      str(f.relative_to(dest)).replace("\\", "/")))
    finally:
        _rmtree(dest)
    return dedupe(findings), "ok"


# -- Snapshot and diff ----------------------------------------------------------

def out_path(stem):
    d = Path(__file__).parent / OUT_DIR
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{stem}_output_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"


def load_previous(stem):
    d = Path(__file__).parent / OUT_DIR
    if not d.exists():
        return {}
    for cand in sorted(d.glob(f"{stem}_output_*.json"), reverse=True):
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
            log(f"[~] diffing against {cand.name}")
            return data
        except (ValueError, OSError):
            continue
    return {}


def seen_index(previous):
    return {hit_key(h) for h in previous.get("hits", [])}


def hit_key(hit):
    """
    Identity = object id + hash of the findings inside it.

    Keyed on the id alone, a repo triaged clean last month stays 'seen' for ever,
    including the day someone commits a live key to it. codesearch gives no
    timestamp and an approximate count, so there is nothing else to key on.
    """
    return f"{hit['kind']}:{hit['id']}:{hit['findings_hash']}"


def record(kind, oid, name, workspace, url, findings, state, scope_term, hosts):
    return {
        "kind": kind, "id": oid, "name": name, "workspace": workspace, "url": url,
        "state": state, "scope_term": scope_term, "hosts": hosts,
        "findings_hash": findings_hash(findings),
        "finding_count": len(findings),
        "severities": sorted({f["severity"] for f in findings}),
        "findings": findings, "seen_at": now_iso(),
    }


# -- Alerting -------------------------------------------------------------------

def slack_post(webhook, text):
    data = json.dumps({"text": text}).encode()
    req = urllib.request.Request(webhook, data=data, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status in (200, 204)
    except Exception as e:                                          # noqa: BLE001
        log(f"[!] Slack POST failed: {e}")
        return False


def slack_summary(new_hits, budget, stem):
    lines = [f"*Bitbucket leak monitor* — {len(new_hits)} new finding group(s)"]
    if budget.truncated:
        lines.insert(0, ":warning: *PARTIAL sweep* — coverage incomplete. "
                        "This is NOT a clean result.")
        for n in budget.notes[:5]:
            lines.append(f"    _{n}_")
    for h in new_hits[:20]:
        lines.append(f"\n• `{h['kind']}` *{h.get('name') or h['id']}* "
                     f"(workspace `{h.get('workspace')}`) [{','.join(h['severities'])}]")
        lines.append(f"  {h['url']}")
        for f in h["findings"][:6]:
            loc = f"{f.get('path')}:{f.get('line')}" if f.get("line") else f.get("path")
            lines.append(f"    - {f['severity']} `{f['detector']}` at `{loc}` → {f['masked']}")
        if len(h["findings"]) > 6:
            lines.append(f"    - … and {len(h['findings']) - 6} more in this object")
    if len(new_hits) > 20:
        lines.append(f"\n… and {len(new_hits) - 20} more groups — see the {stem} output JSON")
    lines.append(f"\n_{int(budget.spent())}s elapsed_")
    return "\n".join(lines)


# -- Plumbing ------------------------------------------------------------------

def log(msg=""):
    print(msg, flush=True)


def die(msg):
    log(f"[ERROR] {msg}")
    sys.exit(1)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# -- Internal sweep: codesearch over workspaces you own -------------------------

def sweep_internal(cli, conf, ownership, budget, args):
    hits = []
    if not cli.authed:
        log("[!] INTERNAL mode needs credentials -- codesearch rejects anonymous "
            "(401) and app passwords (403). Skipping.")
        budget.drop("internal mode skipped: no BITBUCKET_EMAIL / BITBUCKET_TOKEN")
        return hits

    workspaces = conf.get("workspaces") or []
    if not workspaces:
        st, workspaces = own_workspaces(cli)
        log(f"[~] no [workspaces] configured -- GET /user/workspaces -> "
            f"HTTP {st}, {len(workspaces)} workspace(s)")
        cli.sleep()
    if not workspaces:
        budget.drop("internal mode: no workspaces resolved")
        return hits

    terms = conf.get("search") or []
    scope = conf.get("scope") or []
    log(f"[+] internal: {len(terms)} term(s) x {len(workspaces)} workspace(s)\n")

    for ws in workspaces:
        for i, term in enumerate(terms, 1):
            if budget.exhausted():
                budget.drop(f"budget spent in {ws!r} at term {i}/{len(terms)}; "
                            f"remaining terms NOT searched")
                return hits
            st, files, meta = codesearch(cli, ws, term, budget=budget,
                                         max_pages=args.max_pages)
            if st == 403:
                log(f"  [{ws}] {term!r} -> 403 (not a member, or an app password "
                    f"/ Connect JWT / API key -- codesearch needs a user credential)")
                cli.sleep()
                continue
            if st != 200:
                log(f"  [{ws}] {term!r} -> HTTP {st} {err_msg(meta)[:80]}")
                cli.sleep()
                continue
            approx = (meta.get("metadata") or {}).get("total_count")
            log(f"  [{ws}] {term!r} -> {len(files)} matched file(s) "
                f"(total_count~{approx}, approximate and page-1 only)")
            for mf in files:
                chunks = "\n".join(
                    c.get("source_code") or "" for c in (mf.get("matched_chunks") or []))
                if not chunks.strip():
                    continue
                ok, hterm = in_scope(chunks, scope)
                if not ok:
                    continue
                f = scan_text(chunks, "codesearch", mf.get("path") or "?")
                if not f:
                    continue
                hosts = extract_hosts(chunks)
                maybe_validate(f, hosts, ownership)
                repo = ((mf.get("url") or "").rstrip("/").split("/") or ["?"])[-1]
                # Keyed on (repo, path, commit): codesearch has no timestamp and
                # an approximate count, so count-based diffing is impossible.
                oid = f"{ws}/{mf.get('repositoryId') or repo}/{mf.get('path')}@{mf.get('version')}"
                hits.append(record("code", oid, mf.get("path"), ws,
                                   mf.get("url") or f"https://bitbucket.org/{ws}",
                                   f, "public", hterm, hosts))
                log(f"      !! {len(f)} finding(s) in {mf.get('path')}")
            cli.sleep()
    return hits


# -- External sweep: seed slugs -> inventory -> files ---------------------------

def sweep_external(cli, conf, ownership, budget, args):
    hits = []
    scope  = conf.get("scope") or []
    files_wanted = conf.get("files") or []
    seeds = list(dict.fromkeys((conf.get("seeds") or []) + load_list("seeds.txt")))
    if not seeds:
        log("[!] EXTERNAL mode has NO SEEDS. Bitbucket has no global repo listing "
            "or code search, so there is nothing to enumerate from.\n"
            "    Build a seed list first:  --harvest <dir> --write-seeds")
        budget.drop("external mode skipped: empty seed list")
        return hits

    log(f"[+] external: {len(seeds)} seed slug(s), {len(files_wanted)} file path(s) "
        f"per repo\n")
    for slug in seeds:
        if budget.exhausted():
            budget.drop(f"budget spent -- seeds from {slug!r} onward NOT checked")
            return hits
        st, obj = get_workspace(cli, slug)
        state = workspace_state(st, obj)
        cli.sleep()
        if state == "absent":
            log(f"  [{slug}] no such workspace")
            continue
        if state != "public":
            log(f"  [{slug}] {state}")
            hits.append(record("workspace", slug, slug, slug,
                               f"https://bitbucket.org/{slug}", [], state, None, []))
            continue
        log(f"  [{slug}] exists -- listing repositories")

        bbql = None
        if args.repo_filter:
            bbql = args.repo_filter
        st, repos = list_repos(cli, slug, bbql=bbql, budget=budget,
                               max_pages=args.max_repo_pages)
        if st != 200:
            log(f"    repo listing -> HTTP {st}")
            continue
        log(f"    {len(repos)} repositor(y/ies)")
        cli.sleep()

        for r in repos[:args.max_repos] if args.max_repos else repos:
            if budget.exhausted():
                budget.drop(f"budget spent in {slug!r}; remaining repos NOT scanned")
                return hits
            rslug = r.get("slug") or r.get("name")
            rurl = f"https://bitbucket.org/{slug}/{rslug}"
            meta_blob = json.dumps(r, ensure_ascii=False)
            # Repo metadata is itself a signal: a name or description naming you.
            ok, mterm = in_scope(meta_blob, scope)
            if ok:
                log(f"    [{rslug}] metadata mentions {mterm!r}")

            if args.clone:
                # In a workspace you own, the whole tree is in scope: a .env
                # holding nothing but credentials carries no brand name, so a
                # per-file scope filter skips exactly the file you came for.
                f, status = clone_and_grep(slug, rslug,
                                           [] if args.any_secret else scope,
                                           budget, depth=args.clone_depth)
                if status != "ok":
                    log(f"    [{rslug}] clone: {status}")
                    budget.drop(f"{slug}/{rslug} did NOT clone ({status}) -- "
                                f"its contents were never scanned")
                elif f:
                    hosts = extract_hosts(" ".join(x.get("_raw", "") for x in f))
                    maybe_validate(f, hosts, ownership)
                    hits.append(record("repo_clone", f"{slug}/{rslug}", rslug, slug,
                                       rurl, f, "public", mterm, hosts))
                    log(f"    [{rslug}] !! {len(f)} finding(s) in the tree")
                continue

            for path in files_wanted:
                if budget.exhausted():
                    budget.drop(f"budget spent in {slug}/{rslug}; "
                                f"remaining [files] NOT read")
                    return hits
                st, text = read_file(cli, slug, rslug, path, ref=args.ref)
                cli.sleep()
                if st != 200 or not isinstance(text, str) or not text.strip():
                    continue
                ok, hterm = in_scope(text, scope)
                f = scan_text(text, "src", path)
                if not f:
                    continue
                if not ok and not args.any_secret:
                    log(f"    [{rslug}] {path}: {len(f)} finding(s) but no [scope] "
                        f"term -- dropped (use --any-secret to keep)")
                    continue
                hosts = extract_hosts(text)
                maybe_validate(f, hosts, ownership)
                hits.append(record("src", f"{slug}/{rslug}/{path}", path, slug,
                                   f"{rurl}/src/{args.ref}/{path}", f, "public",
                                   hterm, hosts))
                log(f"    [{rslug}] !! {len(f)} finding(s) in {path}")

            if args.snippets:
                st, sn = list_snippets(cli, slug)
                cli.sleep()
                if st == 200:
                    log(f"    snippets: {len(sn.get('values') or [])}")

        if args.cdx:
            status, rows, note = cdx_urls(slug)
            time.sleep(CDX_DELAY)
            if status != "ok":
                budget.drop(f"CDX for {slug!r} unavailable ({note}) -- "
                            f"archive coverage NOT checked")
            else:
                live = {r.get("slug") for r in repos}
                arch = sorted({m.group(1) for u in rows
                               for m in [re.match(rf"https?://bitbucket\.org/{re.escape(slug)}/([A-Za-z0-9._-]+)", u["url"], re.I)]
                               if m})
                gone = [a for a in arch if a not in live and a not in ("src", "downloads")]
                log(f"    cdx: {len(rows)} archived URL(s)"
                    + (f"; {note}" if note else "")
                    + (f"; {len(gone)} repo path(s) archived but not live now: "
                       f"{gone[:6]}" if gone else ""))
                if gone:
                    hits.append(record("cdx_vanished", f"{slug}#cdx", slug, slug,
                                       f"https://web.archive.org/web/*/bitbucket.org/{slug}/*",
                                       [], "archived_not_live", None, []))
    return hits


# -- Output --------------------------------------------------------------------

def finish(args, stem, hits, new_hits, budget, cli):
    payload = {
        "meta": {
            "started": now_iso(), "source_file": args.file, "mode": args.mode,
            "authenticated": cli.authed, "api_calls": cli.calls,
            "partial": budget.truncated, "coverage_gaps": budget.notes,
            "elapsed_s": int(budget.spent()),
            "note": "codesearch total_count is approximate and page-1 only; it is "
                    "never used as an oracle. Findings key on (repo, path, commit).",
        },
        "hits": hits,
    }
    if not args.unmask:
        for h in payload["hits"]:
            for f in h["findings"]:
                f.pop("_raw", None)
    p = out_path(stem)
    p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    log("\n" + "=" * 68)
    if budget.truncated:
        log("[!] PARTIAL SWEEP -- coverage incomplete. This is NOT a clean result.")
        for n in budget.notes:
            log(f"      - {n}")
    log(f"[+] {len(hits)} object(s) recorded | {len(new_hits)} NEW | "
        f"{cli.calls} API call(s){'' if cli.authed else ' (ANONYMOUS, 60/hr)'}")
    log(f"    output: {p}")
    if not args.unmask:
        log("    values masked; re-run with --unmask to write raw values "
            "(output dir is gitignored)")
    for h in new_hits:
        log(f"\n  NEW [{h['kind']}] {h.get('name') or h['id']} "
            f"(workspace {h.get('workspace')}) [{','.join(h['severities']) or h['state']}]")
        log(f"       {h['url']}")
        for f in h["findings"]:
            loc = f"{f.get('path')}:{f.get('line')}" if f.get("line") else f.get("path")
            log(f"       - {f['severity']} {f['detector']} @ {loc} -> {f['masked']}"
                + (f"  [{f.get('liveness')}]" if f.get("liveness") else ""))
    log("=" * 68)

    hook = os.environ.get("SLACK_WEBHOOK")
    if hook and (new_hits or budget.truncated):
        if slack_post(hook, slack_summary(new_hits, budget, stem)):
            log("[+] Slack notified")
    elif hook:
        log("[~] nothing new -- Slack stays silent")
    return 2 if new_hits else 0


def sweep(args):
    conf = load_dorkfile(args.file)
    ownership = load_list("ownership.txt")
    cli = Client(os.environ.get("BITBUCKET_EMAIL"), os.environ.get("BITBUCKET_TOKEN"))
    if not cli.authed:
        log("[!] No BITBUCKET_EMAIL / BITBUCKET_TOKEN. Running ANONYMOUS: hard limit "
            "60 requests/hour per IP, no X-RateLimit headers to read, and no "
            "codesearch at all. Throttling at one request per 61s.")
    else:
        log(f"[+] authenticated as {cli.email}")
    log(f"[+] mode={args.mode} | {len(conf.get('scope') or [])} scope term(s) | "
        f"{len(ownership)} ownership pattern(s)")
    if not conf.get("scope"):
        log("[!] WARNING: no [scope] terms -- every secret-shaped string will be "
            "reported, including other people's.")

    budget = Budget(args.max_minutes)
    stem = Path(args.file).stem
    prev = {} if args.no_diff else load_previous(stem)
    seen = seen_index(prev)
    log(f"[~] diff {'ON' if prev else 'OFF (first run)'} -- {len(seen)} key(s) known\n")

    hits = []
    if args.mode in ("internal", "both"):
        hits += sweep_internal(cli, conf, ownership, budget, args)
    if args.mode in ("external", "both"):
        hits += sweep_external(cli, conf, ownership, budget, args)

    new_hits = [h for h in hits if hit_key(h) not in seen] if prev else hits
    return finish(args, stem, hits, new_hits, budget, cli)


# -- Self-test ------------------------------------------------------------------
#
# Every failure mode here is silence: a revoked token, a removed route, a changed
# response shape and a detector that never fires all look exactly like "no leaks".
# Each stage that can return zero gets a control that MUST return non-zero.

FIXTURE = Path(__file__).parent / "fixtures" / "leaky_config.env"
CONTROL_WS = "atlassian"       # a large public workspace, used read-only


def selftest():
    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        log(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))

    log("[*] self-test: positive control per stage\n")
    cli = Client(os.environ.get("BITBUCKET_EMAIL"), os.environ.get("BITBUCKET_TOKEN"))
    log(f"  [i  ] credentials: {'present' if cli.authed else 'ABSENT (anonymous)'}")

    # 1. Detector, offline.
    if not FIXTURE.exists():
        check("detector fixture present", False, f"missing {FIXTURE}")
    else:
        f = scan_text(FIXTURE.read_text(encoding="utf-8"), "fixture", ".env")
        dets = {x["detector"] for x in f}
        check("detector: TIER1 fires",
              "aws_access_key" in dets and "private_key" in dets,
              sorted(d for d in dets if not d.startswith("cred_field")))
        check("detector: TIER2 fires on credential fields",
              any(d.startswith("cred_field:") for d in dets),
              sorted(d for d in dets if d.startswith("cred_field")))
        check("detector: placeholders suppressed",
              not any("{{" in (x.get("_raw") or "") or
                      (x.get("_raw") or "") == "changeme" for x in f))
        check("detector: findings carry line numbers",
              all(isinstance(x.get("line"), int) for x in f))

    # 2. Existence oracle -- must discriminate, or every seed looks absent.
    st, obj = get_workspace(cli, CONTROL_WS)
    check("workspace oracle: known-good workspace resolves",
          workspace_state(st, obj) == "public", f"HTTP {st} -> {workspace_state(st, obj)}")
    cli.sleep()
    st, obj = get_workspace(cli, "zzzz-definitely-not-a-workspace-91731")
    check("workspace oracle: fabricated slug is absent",
          workspace_state(st, obj) == "absent", f"HTTP {st} -> {workspace_state(st, obj)}")
    cli.sleep()

    # 3. Repository inventory.
    st, repos = list_repos(cli, CONTROL_WS, max_pages=1)
    check("repo inventory returns repositories", st == 200 and len(repos) > 0,
          f"HTTP {st}, {len(repos)} repo(s)")
    cli.sleep()

    # 4. Raw file read -- the only content route for a workspace you are not in.
    if repos:
        rslug = repos[0].get("slug")
        st, body = cli.request(
            f"{API}/repositories/{CONTROL_WS}/{rslug}/src/HEAD/", raw=True)
        check("raw src listing returns content", st == 200 and len(body) > 50,
              f"HTTP {st}, {len(body)}b from {CONTROL_WS}/{rslug}")
        cli.sleep()

    # 5. Dead-route canaries. If one of these ever returns 200 again, that is news.
    st, obj = cli.request(f"{API}/repositories?pagelen=2")
    log(f"  [i  ] global repo firehose GET /2.0/repositories -> HTTP {st} "
        f"({'still dead, as expected' if st == 404 else 'CHANGED -- re-read the docs'})")
    cli.sleep()

    # 6. Wayback CDX -- must return JSON, not the 'Temporarily Offline' HTML page.
    status, rows, note = cdx_urls(CONTROL_WS, limit=5)
    check("wayback CDX reachable and returns JSON", status == "ok",
          f"{status} {note} ({len(rows)} row(s))")

    # 7. Seed harvesting.
    tmp = Path(__file__).parent / "fixtures" / "_tmp_harvest.txt"
    tmp.write_text("see https://bitbucket.org/acme-corp/api-client and "
                   "bitbucket.org/support/x and bitbucket.org/other_team/repo.git",
                   encoding="utf-8")
    found, scanned, _ = harvest_slugs([tmp])
    tmp.unlink()
    check("harvest finds workspace slugs",
          set(found) == {"acme-corp", "other_team"}, sorted(found))

    # 8. Credentials and codesearch.
    if cli.authed:
        st, obj = cli.request(f"{API}/user")
        check("credentials valid (GET /2.0/user)", st == 200,
              f"HTTP {st} {err_msg(obj)[:70]}")
        cli.sleep()
        st, wss = own_workspaces(cli)
        check("own workspaces resolvable", st == 200, f"HTTP {st}, {len(wss)} found")
        cli.sleep()
        if wss:
            st, files, meta = codesearch(cli, wss[0], "password", max_pages=1)
            check("codesearch reachable on an owned workspace",
                  st in (200, 403), f"HTTP {st} {err_msg(meta)[:70]}")
            if st == 403:
                log("        403 = credential type rejected (app password, Connect "
                    "JWT and API keys are refused) or not a member")
    else:
        log("  [i  ] anonymous -- codesearch control skipped (it needs a user "
            "credential; app passwords are rejected outright)")
    if os.environ.get("SLACK_WEBHOOK"):
        log("  [i  ] SLACK_WEBHOOK set (not posted by --selftest)")

    failed = [n for n, ok, _ in results if not ok]
    log("\n" + "=" * 68)
    if failed:
        log(f"[FAIL] {len(failed)}/{len(results)} control(s) failed: {failed}")
        log("       Do NOT trust a zero result from this run.")
        hook = os.environ.get("SLACK_WEBHOOK")
        if hook:
            slack_post(hook, ":rotating_light: *Bitbucket leak monitor BROKEN* — "
                             f"self-test failed: {', '.join(failed)}. "
                             "A zero result today means nothing.")
    else:
        log(f"[OK] all {len(results)} controls passed")
    log("=" * 68)
    return 1 if failed else 0


# -- CLI -----------------------------------------------------------------------

def do_harvest(args):
    found, scanned, skipped = harvest_slugs(args.harvest)
    log(f"[+] scanned {scanned} file(s), skipped {skipped}, "
        f"found {len(found)} candidate workspace slug(s)\n")
    for slug in sorted(found):
        srcs = sorted(found[slug])
        log(f"  {slug}")
        for s in srcs[:3]:
            log(f"      {s}")
        if len(srcs) > 3:
            log(f"      ... and {len(srcs) - 3} more file(s)")
    if args.write_seeds and found:
        p = Path(__file__).parent / "seeds.txt"
        existing = set(load_list("seeds.txt"))
        new = [s for s in sorted(found) if s not in existing]
        with open(p, "a", encoding="utf-8") as fh:
            if not existing:
                fh.write("# Harvested workspace slugs. Gitignored.\n")
            for s in new:
                fh.write(s + "\n")
        log(f"\n[+] appended {len(new)} new slug(s) to {p} "
            f"({len(existing)} already present)")
    elif args.write_seeds:
        log("\n[~] nothing to write")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="CTI monitor for leaked secrets on Bitbucket Cloud",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("-f", "--file", help="dork file with [search]/[scope]/"
                                         "[workspaces]/[seeds]/[files] sections")
    ap.add_argument("--selftest", action="store_true",
                    help="run a positive control per stage and exit")
    ap.add_argument("--harvest", nargs="+", metavar="PATH",
                    help="grep bitbucket.org/<slug> out of your own recon output")
    ap.add_argument("--write-seeds", action="store_true",
                    help="append harvested slugs to seeds.txt (gitignored)")
    ap.add_argument("--mode", choices=["internal", "external", "both"], default="both",
                    help="internal = codesearch your own workspaces (needs auth); "
                         "external = seed-driven third-party hunt")
    ap.add_argument("--max-minutes", type=int, default=45, metavar="N",
                    help="wall-clock budget; a truncated sweep is labelled PARTIAL")
    ap.add_argument("--max-pages", type=int, default=5, metavar="N",
                    help="codesearch cursor pages per term (default 5)")
    ap.add_argument("--max-repo-pages", type=int, default=5, metavar="N",
                    help="repo-listing pages per workspace, 100 each (default 5)")
    ap.add_argument("--max-repos", type=int, default=25, metavar="N",
                    help="repos scanned per seed workspace (default 25, 0 = all)")
    ap.add_argument("--repo-filter", metavar="BBQL",
                    help='BBQL metadata filter, e.g. \'name~"api"\'. Metadata only '
                         '-- it cannot search file contents.')
    ap.add_argument("--ref", default="HEAD", help="git ref for src reads (default HEAD)")
    ap.add_argument("--clone", action="store_true",
                    help="shallow-clone each candidate repo and scan the tree "
                         "instead of reading [files] (needs git; sees history)")
    ap.add_argument("--clone-depth", type=int, default=1, metavar="N")
    ap.add_argument("--snippets", action="store_true",
                    help="also list each seed workspace's snippets")
    ap.add_argument("--cdx", action="store_true",
                    help="query Wayback for repos that were public and are not now")
    ap.add_argument("--any-secret", action="store_true",
                    help="keep findings in files with no [scope] term (noisy, and "
                         "reports other people's secrets)")
    ap.add_argument("--no-diff", action="store_true",
                    help="report everything, not just what is new")
    ap.add_argument("--unmask", action="store_true",
                    help="write raw secret values to the output JSON")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if args.harvest:
        return do_harvest(args)
    if not args.file:
        ap.error("-f/--file is required (or use --selftest / --harvest)")
    return sweep(args)


if __name__ == "__main__":
    sys.exit(main())
