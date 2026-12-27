#!/Users/erikjosephson/.venv/bin/python
"""Regression test: the GitHub Advisory fetch must return advisories that were
REVIEWED after the cursor even when they were published before it (found
2026-12-27: asking for `published > cursor` never returned them).

No network, no writes to the real log.
Run directly: ~/.venv/bin/python test_github_feed.py
"""
import logging
import os
import sys
from datetime import datetime, timezone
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


def item(ghsa, published, reviewed):
    return {"ghsa_id": ghsa, "summary": ghsa, "description": "", "severity": "medium",
            "html_url": f"https://github.com/advisories/{ghsa}",
            "published_at": published, "github_reviewed_at": reviewed,
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "axios"},
                                 "vulnerable_version_range": ">= 1.0.0, < 1.22.0",
                                 "first_patched_version": "1.22.0"}]}


SINCE = datetime(2026, 12, 20, tzinfo=timezone.utc)
PAGES = [
    [item("GHSA-new-publ", "2026-12-21T00:00:00Z", "2026-12-21T01:00:00Z"),   # new
     item("GHSA-late-rev", "2026-12-04T03:30:59Z", "2026-12-23T19:19:46Z")],  # published before, reviewed after
    [item("GHSA-old-edit", "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"),   # only edited in the window
     item("GHSA-no-dates", None, None)],                                      # cannot tell: keep
]
calls: list[tuple] = []
pages_served = PAGES


class FakeResp:
    def __init__(self, data, next_url):
        self._data = data
        self.links = {"next": {"url": next_url}} if next_url else {}

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def fake_get(url, headers=None, params=None, timeout=None):
    calls.append((url, params))
    n = int(url.rsplit("page=", 1)[1]) if "page=" in url else 0
    nxt = f"https://api.github.com/advisories?page={n + 1}" if n + 1 < len(pages_served) else None
    return FakeResp(pages_served[n], nxt)


sm.httpx.get = fake_get
sm._FETCH_FAILURES.clear()
got = [a.id for a in sm.fetch_github_advisories(SINCE)]

check("asks by modified date, not publish date",
      calls[0][1].get("modified") == ">2026-12-20T00:00:00Z" and "published" not in calls[0][1])
check("follows the next-page link", len(calls) == 2 and calls[1][1] is None)
check("newly published advisory is returned", "ghsa:GHSA-new-publ" in got)
check("advisory published earlier but reviewed in the window is returned", "ghsa:GHSA-late-rev" in got)
check("a plain edit of an old advisory is dropped", "ghsa:GHSA-old-edit" not in got)
check("an advisory with no dates is kept, not dropped", "ghsa:GHSA-no-dates" in got)
check("no failure on a complete fetch", not sm._FETCH_FAILURES)

# More pages than the cap: use what was read, but report the fetch as failed
# so the cursor is held.
sm.GH_ADVISORY_MAX_PAGES = 1
calls.clear()
got = [a.id for a in sm.fetch_github_advisories(SINCE)]
check("page cap stops the paging", len(calls) == 1)
check("what was read is still returned", "ghsa:GHSA-late-rev" in got)
check("an incomplete window is a GitHub Advisory failure", sm._FETCH_FAILURES == {"GitHub Advisory"})

print()
if failures:
    print(f"{len(failures)} FAILED")
    sys.exit(1)
print("all passed")
