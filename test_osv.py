#!/Users/erikjosephson/.venv/bin/python
"""Regression test for the OSV channel and the exposure check (2026-12-27).

Three faults let a medium axios advisory through unnoticed:
  1. OSV's querybatch returns ids only; they were parsed as full records, so
     every OSV advisory had no title, severity or ranges and was dropped.
  2. "MODERATE" (OSV / GitHub wording) was not a known severity and ranked 0.
  3. check_exposure tested only the first range per package, so a 1.x install
     was "not affected" when the advisory listed its 0.x range first.

No network, no email, no writes to the real log.
Run directly: ~/.venv/bin/python test_osv.py
"""
import logging
import os
import sys
from pathlib import Path

os.environ.setdefault("FASTMAIL_USER", "dummy@example.com")
os.environ.setdefault("FASTMAIL_APP_PASSWORD", "dummy")
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")

sys.path.insert(0, str(Path(__file__).parent))
import security_monitor as sm

_root = logging.getLogger()
for h in list(_root.handlers):
    if isinstance(h, logging.FileHandler):
        _root.removeHandler(h)
        h.close()

failures = []


def check(desc, cond):
    print(("PASS" if cond else "FAIL") + f": {desc}")
    if not cond:
        failures.append(desc)


# ── Fixtures ──────────────────────────────────────────────────────────────────
INSTALLED = {"npm": {"axios":   [("1.21.1", "app/frontend", "/x/app/frontend")],
                     "lodash":  [("4.17.21", "app/frontend", "/x/app/frontend")],
                     "leftpad": [("1.0.0", "app/frontend", "/x/app/frontend")]},
             "pypi": {"pypdf":  [("6.20.0", "app/backend", "/x/app/backend")]}}

RECORDS = {
    "GHSA-aaaa-aaaa-aaaa": {            # two release lines, 0.x listed first
        "id": "GHSA-aaaa-aaaa-aaaa", "summary": "Axios redirect bypass", "details": "d",
        "database_specific": {"severity": "MODERATE"},
        "affected": [
            {"package": {"name": "axios", "ecosystem": "npm"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.36.0"}]}]},
            {"package": {"name": "axios", "ecosystem": "npm"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.22.0"}]}]},
        ]},
    "GHSA-bbbb-bbbb-bbbb": {            # installed version is outside the range
        "id": "GHSA-bbbb-bbbb-bbbb", "summary": "Old lodash bug",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.12"}]}]}]},
    "PYSEC-2026-1": {                   # PyPI record that is an alias of a GHSA
        "id": "PYSEC-2026-1", "aliases": ["CVE-2026-1", "GHSA-cccc-cccc-cccc"], "summary": "pypdf loop",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/7.5"}],
        "affected": [{"package": {"name": "pypdf", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.2.0"}]}]}]},
    "MAL-2026-9": {                     # malicious package, no severity given
        "id": "MAL-2026-9", "summary": "Malicious code in leftpad",
        "affected": [{"package": {"name": "leftpad", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
}
detail_calls: list[str] = []
detail_down: set[str] = set()


class FakeResp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def fake_post(url, json=None, timeout=None):
    # What OSV really sends: ids and modified dates, nothing else.
    return FakeResp({"results": [{"vulns": [{"id": i, "modified": "2026-12-01T00:00:00Z"}]}
                                 for i in RECORDS]})


class FakeClient:
    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url):
        vid = url.rsplit("/", 1)[-1]
        detail_calls.append(vid)
        if vid in detail_down:
            raise OSError("timeout")
        return FakeResp(RECORDS[vid])


sm.httpx.post   = fake_post
sm.httpx.Client = FakeClient

# ── 1. Severity names ─────────────────────────────────────────────────────────
check("MODERATE is MEDIUM", sm._normalize_severity("moderate") == "MEDIUM")
check("an unknown word is UNKNOWN, not rank 0 under its own name",
      sm._normalize_severity("spicy") == "UNKNOWN" and sm._normalize_severity(None) == "UNKNOWN")
check("Advisory normalises on construction",
      sm.Advisory("x", "s", "t", "d", "Moderate", "u", "p").severity == "MEDIUM")

# ── 2. Events → ranges ────────────────────────────────────────────────────────
check("one interval", sm._osv_events_to_ranges([{"introduced": "1.0.0"}, {"fixed": "1.22.0"}])
      == [(">= 1.0.0, < 1.22.0", "1.22.0")])
check("two intervals in one range are both kept",
      sm._osv_events_to_ranges([{"introduced": "0"}, {"fixed": "0.5.0"}, {"introduced": "1.0.0"}, {"fixed": "1.2.0"}])
      == [(">= 0.0.0, < 0.5.0", "0.5.0"), (">= 1.0.0, < 1.2.0", "1.2.0")])
check("last_affected is inclusive", sm._osv_events_to_ranges([{"introduced": "2.0.0"}, {"last_affected": "2.3.0"}])
      == [(">= 2.0.0, <= 2.3.0", None)])
check("no fix yet is open-ended", sm._osv_events_to_ranges([{"introduced": "0"}]) == [(">= 0.0.0", None)])

# ── 3. fetch_osv reads the full records ───────────────────────────────────────
sm._FETCH_FAILURES.clear()
advs = {a.id: a for a in sm.fetch_osv(INSTALLED)}
check("every id got a detail request", sorted(detail_calls) == sorted(RECORDS))
check("GHSA ids share the GitHub feed's id form", "ghsa:GHSA-aaaa-aaaa-aaaa" in advs)
check("a PYSEC record takes its GHSA alias as id", "ghsa:GHSA-cccc-cccc-cccc" in advs)
check("a record with no GHSA keeps an osv: id", "osv:MAL-2026-9" in advs)
a = advs["ghsa:GHSA-aaaa-aaaa-aaaa"]
check("title, severity and both ranges are read",
      a.title == "Axios redirect bypass" and a.severity == "MEDIUM" and len(a.affected_ranges) == 2)
check("CVSS score fills in a missing severity", advs["ghsa:GHSA-cccc-cccc-cccc"].severity == "HIGH")
check("ECOSYSTEM ranges (PyPI) are read", len(advs["ghsa:GHSA-cccc-cccc-cccc"].affected_ranges) == 1)
check("a malicious package is CRITICAL", advs["osv:MAL-2026-9"].severity == "CRITICAL")
check("no failure recorded on a clean fetch", not sm._FETCH_FAILURES)
check("raw ids recorded so aliases are not refetched", sm._OSV_RAW_SEEN == set(RECORDS))

# ── 4. Seen ids are not refetched; failed details are retried ─────────────────
detail_calls.clear()
seen = {"ghsa:GHSA-aaaa-aaaa-aaaa", "osv:PYSEC-2026-1"}
got = sm.fetch_osv(INSTALLED, skip_ids=seen)
check("seen ids cost no detail request", sorted(detail_calls) == ["GHSA-bbbb-bbbb-bbbb", "MAL-2026-9"])
detail_calls.clear()
detail_down.add("MAL-2026-9")
sm._FETCH_FAILURES.clear()
got = sm.fetch_osv(INSTALLED)
check("a failed detail request is an OSV failure", sm._FETCH_FAILURES == {"OSV"})
check("the failed advisory is not returned, so it is not marked seen",
      all(g.id != "osv:MAL-2026-9" for g in got) and "MAL-2026-9" not in sm._OSV_RAW_SEEN)
detail_down.clear()
sm._FETCH_FAILURES.clear()

# ── 5. check_exposure tests every range ───────────────────────────────────────
hits = sm.check_exposure(a, INSTALLED)
check("1.x install is exposed although the 0.x range is listed first",
      len(hits) == 1 and hits[0]["exposed"] is True and hits[0]["fix"] == "1.22.0")
hits = sm.check_exposure(advs["ghsa:GHSA-bbbb-bbbb-bbbb"], INSTALLED)
check("version outside every range is not exposed", len(hits) == 1 and hits[0]["exposed"] is False)

# ── 6. OSV exposure is a version comparison ───────────────────────────────────
out = {adv.id: (reason, sev) for adv, reason, sev in sm.osv_exposed(list(advs.values()), INSTALLED)}
check("exposed advisories are reported, the unexposed one is not",
      set(out) == {"ghsa:GHSA-aaaa-aaaa-aaaa", "ghsa:GHSA-cccc-cccc-cccc", "osv:MAL-2026-9"})
check("reason names the package, version and project",
      "axios 1.21.1 in app/frontend" in out["ghsa:GHSA-aaaa-aaaa-aaaa"][0])
low = sm.Advisory("ghsa:GHSA-low", "OSV", "t", "d", "LOW", "u", "p",
                  affected_ranges=[{"ecosystem": "npm", "name": "axios", "specifier": ">= 1.0.0", "fixed": None}])
check("a LOW exposed advisory is not alerted", sm.osv_exposed([low], INSTALLED) == [])
unk = sm.Advisory("ghsa:GHSA-unk", "OSV", "t", "d", None, "u", "p",
                  affected_ranges=[{"ecosystem": "npm", "name": "axios", "specifier": ">= 1.0.0", "fixed": None}])
check("no stated severity counts as MEDIUM", [s for _, _, s in sm.osv_exposed([unk], INSTALLED)] == ["MEDIUM"])

print()
if failures:
    print(f"{len(failures)} FAILED")
    sys.exit(1)
print("all passed")
