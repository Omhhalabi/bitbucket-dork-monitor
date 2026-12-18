# bitbucket-dork-monitor

A CTI monitor for leaked secrets on Bitbucket Cloud. Stdlib only, no dependencies.

It does two jobs that share nothing but a detector and a diff:

- **INTERNAL** — secret-scan the workspaces you own, through the only code search
  Bitbucket Cloud still has.
- **EXTERNAL** — hunt third parties leaking *your* secrets: customers, integrators,
  ex-contractors.

Companion to [`postman-dork-monitor`](https://github.com/Omhhalabi/postman-dork-monitor).

## Read this before you plan a Bitbucket hunt

**Bitbucket Cloud has no global code search and no global repository listing.**
Every one of these was probed live on 2026-12-18:

| Route | Result |
|---|---|
| `GET /2.0/repositories` (public repo firehose) | **404** — gone, and removed from the OpenAPI spec |
| `GET /2.0/workspaces/{ws}/search/code` | removed permanently 2026-11-15 |
| `GET /2.0/snippets` (global snippet listing) | **405** — POST only, no search |
| `POST /2.0/workspaces/{ws}/codesearch` | works, but **403s non-members** |
| `bitbucket.org/robots.txt` | blocks engines from file contents, so `site:` dorking cannot see inside files |
| App passwords | disabled 2026-06-09, and codesearch rejects them regardless |

So for a third party there is **no discovery oracle**. Every external lookup needs a
workspace slug handed to it from outside Bitbucket. **The seed list is the tool:**

```
python3 bitbucket_dorks.py --harvest ../recon-output --write-seeds
```

That greps `bitbucket.org/<slug>` out of recon reports, JS bundles, subdomain data —
whatever you already hold — and appends to a gitignored `seeds.txt`.

This is the single biggest difference from GitHub dorking, and the reason a
GitHub-shaped tool does not port across.

## Setup

```
export BITBUCKET_EMAIL=you@example.com
export BITBUCKET_TOKEN=<Atlassian API token>   # app passwords are dead
export SLACK_WEBHOOK=https://hooks.slack.com/services/...   # optional
cp ownership.txt.example ownership.txt         # your hosts; gitignored
```

REST auth is Basic `email:token`. (`x-token-auth` is the *git clone* username
convention, not a REST bearer scheme.)

Running without credentials still works for the external hunt, but anonymous is a
hard **60 requests/hour per IP** with **no `X-RateLimit-*` headers to read**, so the
client self-throttles blind at one request per 61s. Internal mode is skipped
entirely and says so.

## Usage

```
python3 bitbucket_dorks.py --selftest                       # a control per stage
python3 bitbucket_dorks.py -f bitbucket_dorks.txt --mode both
python3 bitbucket_dorks.py -f dorks.txt --mode external --clone --cdx
python3 bitbucket_dorks.py --harvest ../recon ../bundles --write-seeds
```

The dork file is plain lines with `[section]` headers: `[search]` (codesearch terms),
`[scope]` (literal terms a fetched file must contain), `[workspaces]` (yours),
`[seeds]` (third-party slugs), `[files]` (paths read from each candidate repo).

Exit code `2` means new findings, `1` means a self-test failure, `0` means nothing new.

## What it will not do

Findings are **classified, never probed**. `maybe_validate()` only tags eligibility,
and a credential is eligible only when the request that would carry it targets a host
in `ownership.txt`. A hit may be a customer's own AWS key in their own public repo;
testing it is authenticating with someone else's credential, on a cron, with nothing
covering it. Wire a prober in yourself if you want one.

Secret values are masked everywhere except the gitignored output JSON under
`--unmask`.

## Measured traps

Every one of these was found by running the thing, not by reading docs.

1. **`pat` is `pattern`, not `personal_access_token`.** It produced 2 of 6 false
   positives on the first real repository scanned (a Rust codebase: `let pat =
   fills(...)`). Removed from the credential key set.
2. **Source code is not configuration.** `let password = (!verifier.is_empty())` and
   `password: Some(PasswordHash {` both captured Rust as the "secret". A code-search
   monitor meets source far more often than config, so values that start
   non-alphanumeric, contain `(){}[];!`, or are language keywords are rejected.
   *Known gap: a genuine passphrase containing those characters is missed.* TIER1
   shaped-token detection never consults this guard.
3. **`change-me` is not `changeme`.** The filler list split it into `change` + `me`,
   neither of which was filler, so a documented README placeholder was reported as a
   live credential.
4. **A failed clone is not a clean repo.** `git` marks objects under `.git`
   read-only; on Windows `shutil.rmtree` raises, `ignore_errors=True` hides it, the
   stale directory survives, the next clone fails on "destination path already
   exists" — and the run still prints zero findings. Fixed, and a clone failure now
   marks the sweep **PARTIAL**.
5. **Wayback CDX prefix matching is not path-segment aware.** `bitbucket.org/
   atlassian/*` also returned `atlassian-addon-tester`. In the live self-test **4 of 5
   rows were sibling workspaces** — an 80% false-attribution rate without the exact
   `/<workspace>/` boundary filter.
6. **CDX intermittently serves an HTML "Temporarily Offline" page instead of JSON.**
   Detected as non-JSON and reported as a coverage gap, never as an empty result.
7. **codesearch cannot be diffed on counts.** `metadata.total_count` is approximate
   and meaningful on page 1 only, results are relevance-ranked with no timestamp or
   sort control, and cursors are not valid across runs. Findings key on
   `(repo, path, commit)` and page the full set every time.
8. **codesearch `branches`/`forks` filters only work as the *entire* filter set.**
   They cannot be combined with `ext:`/`path:`/`repo:`, so "*.env across all branches"
   needs two passes. Forks are included by default.
9. **BBQL filters metadata only** — name, description, language, dates, project,
   size, fork policy. It is an inventory filter, not a dork engine, and `pagelen`
   is capped at 100.
10. **A scope filter applied per file skips the file you came for.** In a workspace
    you own, a `.env` holding nothing but credentials carries no brand name.
    `--any-secret` drops the filter for that case.

## Verification

Zero is the dangerous answer: a revoked token, a removed route, a changed response
shape and a detector that never fires all look exactly like "no leaks".

- **77 offline assertions**, no network (`python3 test_bitbucket_dorks.py`). Six of
  them are the real-world false positives above, pinned as regressions.
- **Eight deliberate mutations**, 7 caught. Each guard is pinned by a value only it
  rejects — otherwise deleting a redundant guard keeps every assertion green.
- **A positive control per stage** in `--selftest`: the existence oracle must resolve
  a known-good workspace *and* reject a fabricated one; inventory must return repos;
  the raw `src` read must return bytes; CDX must return JSON. A failure posts to
  Slack saying a zero means nothing today.
- **Suppression is audited, not assumed.** On a real 793-file tree, 5 credential-named
  candidates were found and all 5 suppressed — each with a stated reason, checked
  one by one to confirm no real secret was hiding behind a guard.

**Not covered by a test:** that `sweep_external` actually calls `budget.drop()` on a
clone failure. The mechanism and the wiring are both verified by hand — the wiring
only by observing the pre-fix run — but a mutation removing that call still passes
the suite, because testing it needs a network fixture.

## Files

```
bitbucket_dorks.py        the tool
test_bitbucket_dorks.py   77 offline assertions
bitbucket_dorks.txt       dork list (replace the example scope with yours)
ownership.txt.example     copy to ownership.txt; gitignored
fixtures/                 detector fixture with planted positives AND negatives
```

`ownership.txt`, `seeds.txt`, `*.local.*`, `*.log`, `.clones/` and `Dorks Outputs/`
are gitignored: a sweep log holds the workspace slugs and repo names the search
returned.
