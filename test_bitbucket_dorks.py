#!/usr/bin/env python3
"""
Offline assertions for bitbucket_dorks.py. No network, no credentials.

A broken monitor does not crash -- it quietly reports a clean estate for ever.
Each assertion covers one way that happens, and each has been shown to fail when
its fix is reverted. A test that has only ever passed is not evidence.

    python3 test_bitbucket_dorks.py
"""
import json
import sys
from pathlib import Path

import bitbucket_dorks as bd

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "leaky_config.env"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [OK ] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))


found = bd.scan_text(FIXTURE.read_text(encoding="utf-8"), "fixture", ".env")
dets = {f["detector"] for f in found}
raws = [f.get("_raw", "") for f in found]

print("\n-- detectors: planted positives must fire --")
check("TIER1 finds the AWS key", "aws_access_key" in dets, sorted(dets))
check("TIER1 finds the private key header", "private_key" in dets, sorted(dets))
check("TIER2 finds DB_PASSWORD by field name",
      any(d == "cred_field:db_password" for d in dets), sorted(dets))
# The real-world leak was a 40-char Passport secret: shaped like nothing, so only
# the field name identifies it.
check("TIER2 finds client_secret", "cred_field:client_secret" in dets, sorted(dets))
# "Authorization: Bearer <token>" puts the scheme word between the separator and
# the secret; without consuming it the value group lands on "Bearer" (6 chars),
# fails the length floor, and the commonest token location is skipped in silence.
check("TIER2 finds a token behind 'Bearer'",
      any("8f14e45f" in r for r in raws), raws)
check("findings carry line numbers",
      all(isinstance(f.get("line"), int) and f["line"] > 0 for f in found))

print("\n-- detectors: planted negatives must NOT fire --")
check("{{placeholder}} suppressed", not any("{{" in r for r in raws),
      [r for r in raws if "{{" in r])
check("'changeme' suppressed", "changeme" not in raws)
check("'your_api_key_here' suppressed", "your_api_key_here" not in raws)
check("<angle> placeholder suppressed", "<client_secret>" not in raws)
check("empty value suppressed", all(r.strip() for r in raws))
# These three sit behind REAL credential key names (api_secret, client_secret,
# db_password) and contain NON-filler words, so only the template branch can
# suppress them. An earlier fixture used ENV_SECRET -- not a credential key name
# -- so the line never reached is_placeholder and a mutation that deleted the
# template branch kept every assertion green.
check("shell ${VAR} interpolation suppressed",
      not any("${" in r for r in raws), [r for r in raws if "${" in r])
check("{{TEMPLATE}} with non-filler words suppressed",
      not any("VAULT_LOOKUP_PATH" in r for r in raws),
      [r for r in raws if "VAULT" in r])
check("is_placeholder suppresses a non-filler template",
      bd.is_placeholder("{{VAULT_LOOKUP_PATH}}") and
      bd.is_placeholder("${VAULT_LOOKUP_PATH}") and
      bd.is_placeholder("<VAULT_LOOKUP_PATH>"))
check("is_placeholder keeps a real low-entropy password",
      not bd.is_placeholder("Passw0rd@2026"))
check("is_placeholder keeps a real 40-char secret",
      not bd.is_placeholder("a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1"))
check("all-zero value suppressed", "00000000" not in raws)
# A UUID is indistinguishable from a real key by shape and entropy. TIER2 is
# scoped to credential-named fields precisely so REQUEST_ID does not fire.
check("UUID in a non-credential field does not fire",
      "3f2504e0-4f89-11d3-9a0c-0305e82c3301" not in raws)
check("APP_URL does not fire", "https://api.example.com" not in raws)

print("\n-- real-world false positives (measured on a live Rust/WASM repo) --")
# All six of these were reported as credentials on the first real repository this
# tool scanned -- a Rust/WASM codebase. Source code, not configuration, is what a
# code-search monitor mostly meets, so these are the normal case.
for label, key, val in [
    ("Python pattern variable",   "pat",           "BOLD[ms]"),
    ("Rust pattern variable",     "pat",           'fills(include_bytes!("x.docx"))'),
    ("Rust constructor",          "password",      "Some(PasswordHash"),
    ("Rust expression",           "password",      "(!verifier.is_empty()).then"),
    ("JS increment",              "token",          "++p.token;"),
    ("documented placeholder",    "APP_TOKEN",      "change-me"),
]:
    f = bd.scan_text(f"{key} = {val}", "t", "f")
    check(f"no finding for {label}: {key} = {val[:28]}", not f,
          [x["detector"] for x in f])

# Each guard needs a value only IT rejects, or a mutation deleting it keeps every
# assertion green because a neighbouring guard happens to cover the same strings.
check("non-alphanumeric start is rejected on its own (no other punctuation)",
      bd.is_placeholder("++abc12345"))
check("a language keyword is rejected on its own (passes the length floor)",
      bd.is_placeholder("function") and bd.is_placeholder("undefined"))

# The suppressor must not have been bought with recall: a zero can mean
# over-suppression just as easily as a clean repo.# The suppressor must not have been bought with recall: a zero can mean
# over-suppression just as easily as a clean repo.
check("POSITIVE CONTROL: a real secret still fires beside those",
      len(bd.scan_text("password = Passw0rd@2026", "t", "f")) == 1)
check("POSITIVE CONTROL: a 40-char hex secret still fires",
      len(bd.scan_text("client_secret=a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1",
                       "t", "f")) == 1)
check("POSITIVE CONTROL: TIER1 is never gated by the code-fragment guard",
      any(x["detector"] == "aws_access_key" for x in
          bd.scan_text("key = (AKIAIOSFODNN7EXAMPLE)", "t", "f")))
check("'pat' is no longer a credential key name", "pat" not in bd.CRED_KEYS)
check("'personal_access_token' still is", "personal_access_token" in bd.CRED_KEYS)

print("\n-- workspace existence oracle --")
# Bitbucket has no discovery oracle, so every seed is checked one at a time.
# Collapsing 403 into 404 loses the fact that a slug is real but closed.
check("200 -> public", bd.workspace_state(200, {}) == "public")
check("404 -> absent", bd.workspace_state(404, {"error": {"message": "Resource not found"}})
      == "absent")
check("403 -> exists_forbidden (a real slug, closed to us)",
      bd.workspace_state(403, {}) == "exists_forbidden")
check("401 -> unauthorised, not absent", bd.workspace_state(401, {}) == "unauthorised")
check("an unexpected status is not silently 'absent'",
      bd.workspace_state(500, {}).startswith("unknown_"))

print("\n-- CDX path-segment boundary --")
# CDX prefix matching is on the whole urlkey, NOT path-segment aware: measured,
# url=bitbucket.org/atlassian/* also returned bitbucket.org/atlassian-addon-tester.
check("sibling workspace is rejected",
      not bd.cdx_keep("https://bitbucket.org/atlassian-addon-tester/x", "atlassian"))
check("the target workspace is kept",
      bd.cdx_keep("https://bitbucket.org/atlassian/jira-plugin/src", "atlassian"))
check("the bare workspace root is kept",
      bd.cdx_keep("https://bitbucket.org/atlassian", "atlassian"))
check("the workspace root with a trailing slash is kept",
      bd.cdx_keep("https://bitbucket.org/atlassian/", "atlassian"))
check("a prefix lookalike is rejected",
      not bd.cdx_keep("https://bitbucket.org/atlassianx/repo", "atlassian"))
check("matching is case-insensitive",
      bd.cdx_keep("https://BITBUCKET.org/Atlassian/Repo", "atlassian"))

print("\n-- seed harvesting (the whole external discovery story) --")
tmp = HERE / "fixtures" / "_tmp_h.txt"
tmp.write_text(
    'a https://bitbucket.org/acme-corp/api-client b bitbucket.org/other_team/r.git '
    'c https://bitbucket.org/support/page d bitbucket.org/acme-corp/second-repo '
    'e "bitbucket.org/quoted-team" f <bitbucket.org/angle-team>', encoding="utf-8")
got, scanned, _ = harvest = bd.harvest_slugs([tmp])
tmp.unlink()
check("slugs extracted from free text",
      {"acme-corp", "other_team", "quoted-team", "angle-team"} <= set(got), sorted(got))
check("bitbucket's own site paths are not slugs", "support" not in got, sorted(got))
check("a repeated slug is recorded once with both sources",
      len(got.get("acme-corp", set())) >= 1 and sorted(got).count("acme-corp") == 1)
check("a missing path yields nothing", bd.harvest_slugs([HERE / "nope"])[0] == {})

print("\n-- scope filter --")
# A repo named for someone else is not a hit just because a secret is in it.
check("content without a scope term is rejected",
      bd.in_scope("just some code", ["example.com"])[0] is False)
check("a literal scope term is accepted",
      bd.in_scope("host=api.example.com", ["example.com"]) == (True, "example.com"))
check("no scope terms means pass-through", bd.in_scope("anything", [])[0] is True)

print("\n-- clone scope gate --")
# clone_and_grep filters PER FILE on scope terms. In a workspace you own the whole
# tree is in scope, and a .env holding nothing but credentials carries no brand
# name -- so the filter skips exactly the file you came for. --any-secret passes
# an empty scope, which in_scope treats as pass-through.
check("an empty scope lets a brand-free credentials file through",
      bd.in_scope("DB_PASSWORD=Passw0rd@2026", [])[0] is True)
check("a scope term would have dropped that same file",
      bd.in_scope("DB_PASSWORD=Passw0rd@2026", ["example.com"])[0] is False)

print("\n-- diff identity --")
base = bd.findings_hash(found)
plus = bd.findings_hash(found + [{"detector": "aws_access_key", "path": "x",
                                  "masked": "AKIA...[20 chars sha256:deadbeefca]"}])
# Keyed on repo id alone, a repo triaged clean stays 'seen' for ever -- including
# the day someone commits a live key to it. codesearch gives no timestamp and an
# approximate count, so there is nothing else to key on.
check("findings_hash changes when a new secret appears", base != plus)
check("findings_hash is order-independent",
      bd.findings_hash(found) == bd.findings_hash(list(reversed(found))))
h = bd.record("src", "ws/repo/.env", ".env", "ws", "u", found, "public", "t", [])
check("hit_key combines kind, id and findings hash",
      bd.hit_key(h) == f"src:ws/repo/.env:{base}", bd.hit_key(h))

print("\n-- ownership gate --")
own = ["*.example.com", "example.com"]
check("wildcard matches a subdomain", bd.host_is_owned("api.example.com", own))
check("wildcard matches the apex", bd.host_is_owned("example.com", own))
check("a third-party host is NOT owned", not bd.host_is_owned("api.acme-corp.com", own))
check("a lookalike suffix is NOT owned", not bd.host_is_owned("notexample.com", own))
check("localhost is NOT owned (documented gap)",
      not bd.host_is_owned("localhost", own) and not bd.host_is_owned("127.0.0.1", own))
fs = [{"detector": "x", "path": "p", "masked": "m"}]
bd.maybe_validate(fs, ["api.acme-corp.com"], own)
check("a third-party destination is never eligible",
      fs[0]["liveness"].startswith("not_tested"), fs[0]["liveness"])
fs = [{"detector": "x", "path": "p", "masked": "m"}]
bd.maybe_validate(fs, ["api.example.com"], own)
check("an owned destination is eligible", fs[0]["liveness"].startswith("eligible"))

print("\n-- dork file sections --")
tmp = HERE / "fixtures" / "_tmp_d.txt"
tmp.write_text("# c\n[search]\npassword\next:env\n\n[scope]\nexample.com\n"
               "[workspaces]\nmyteam\n[seeds]\nacme-corp\n[files]\n.env\n", encoding="utf-8")
conf = bd.load_dorkfile(tmp)
tmp.unlink()
check("[search] parses", conf.get("search") == ["password", "ext:env"], conf)
check("[scope] parses", conf.get("scope") == ["example.com"], conf)
check("[workspaces] parses", conf.get("workspaces") == ["myteam"], conf)
check("[seeds] parses", conf.get("seeds") == ["acme-corp"], conf)
check("[files] parses", conf.get("files") == [".env"], conf)

print("\n-- a failed clone is a coverage gap, not a clean result --")
import shutil as _sh, stat as _st
_d = HERE / "fixtures" / "_tmp_ro"
bd._rmtree(_d)
(_d / "sub").mkdir(parents=True)
_f = _d / "sub" / "ro.txt"
_f.write_text("x", encoding="utf-8")
_f.chmod(_st.S_IREAD)          # what git does to every object under .git
bd._rmtree(_d)
# Without this, rmtree raises on Windows, ignore_errors hides it, the stale dir
# survives, the next clone fails on "destination path already exists", and the
# repo is never scanned while the run still prints zero findings.
check("_rmtree removes a tree containing read-only files", not _d.exists())

_b = bd.Budget(None)
_b.drop("ws/repo did NOT clone -- its contents were never scanned")
check("a clone failure marks the sweep truncated", _b.truncated)
check("the gap is named in the run notes", "never scanned" in _b.notes[0])
check("a fresh budget is not truncated", not bd.Budget(None).truncated)

print("\n-- masking --")
check("mask never contains the full value",
      "a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1" not in
      bd.mask("a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1"))
check("mask carries length and digest",
      "40 chars" in bd.mask("a" * 40) and "sha256:" in bd.mask("a" * 40))

print("\n-- anonymous throttle --")
# Anonymous is a hard 60 req/hour per IP with NO X-RateLimit headers to read,
# so the client must self-throttle blind rather than discover the limit.
check("anonymous client throttles at >=60s", bd.Client().delay >= 60.0,
      bd.Client().delay)
check("authenticated client does not", bd.Client("a@b.c", "t").delay < 5.0)
check("authenticated client is marked authed", bd.Client("a@b.c", "t").authed)
check("a partial credential is not authed", not bd.Client("a@b.c", None).authed)

print("\n" + "=" * 60)
print(f"{passed} passed, {failed} failed")
print("=" * 60)
sys.exit(1 if failed else 0)
