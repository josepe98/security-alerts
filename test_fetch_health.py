#!/Users/erikjosephson/.venv/bin/python
"""Regression test: a run that cannot reach its sources must not look like a
quiet run (found 2026-12-26: six runs with no network logged "Run complete",
sent nothing, and moved the advisory cursor past a window nobody had fetched).

Checks, with no network, no email and no writes to the real log or state:
  - every fetcher records its own failure
  - the advisory cursor is held when the advisory fetch fails, moved otherwise
  - a total outage is alerted, and stays pending until an email is delivered
  - the first run after an outage reports it
  - failing sources appear in the daily digest

Run directly: ~/.venv/bin/python test_fetch_health.py
"""
import json
import logging
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("FASTMAIL_USER", "dummy@example.com")
os.environ.setdefault("FASTMAIL_APP_PASSWORD", "dummy")
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")

sys.path.insert(0, str(Path(__file__).parent))
import security_monitor as sm

# Keep test output out of the real security_monitor.log.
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


sent: list[str] = []
smtp_up = True


def fake_send(subject, body_html, body_text):
    if not smtp_up:
        raise OSError("no network")
    sent.append(subject)


def boom(*a, **k):
    raise OSError("nodename nor servname provided, or not known")


sm._send = fake_send
ALL = set(sm.FETCH_SOURCES)
t0 = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)

# ── 1. Every fetcher records its failure ──────────────────────────────────────
real_get, real_post = sm.httpx.get, sm.httpx.post
sm.httpx.get = sm.httpx.post = boom
try:
    sm._FETCH_FAILURES.clear()
    got = []
    got += sm.fetch_cisa()
    got += sm.fetch_github_blog()
    got += sm.fetch_bleeping_computer()
    got += sm.fetch_krebs()
    got += sm.fetch_github_advisories(t0)
    got += sm.fetch_osv({"npm": {"vite": []}})
finally:
    sm.httpx.get, sm.httpx.post = real_get, real_post
check("fetchers still return empty lists on error", got == [])
check("all six fetchers recorded a failure", set(sm._FETCH_FAILURES) == ALL)
sm._FETCH_FAILURES.clear()
check("OSV with nothing to query is not a failure",
      sm.fetch_osv({}) == [] and not sm._FETCH_FAILURES)

# ── 2. Cursor: held on failure, moved on success ──────────────────────────────
with tempfile.TemporaryDirectory() as td:
    sm.STATE_FILE = Path(td) / "state.json"
    old = "2026-12-25T20:23:47+00:00"
    state = {"seen_ids": ["a"], "last_run": old}
    sm.save_state(state, cursor=None)
    check("cursor held when no cursor is passed",
          json.loads(sm.STATE_FILE.read_text())["last_run"] == old)
    sm.save_state(state, cursor=t0)
    check("cursor moves to the run start when passed",
          json.loads(sm.STATE_FILE.read_text())["last_run"] == t0.isoformat())

# ── 3. Total outage with no SMTP: pending, not lost ───────────────────────────
state = {}
smtp_up = False
for i in range(3):
    r = sm.track_fetch_health(state, ALL, t0 + timedelta(hours=i))
check("total outage is reported as all-failed", r is True)
check("outage counts its runs", state["fetch_outage"]["runs"] == 3)
check("outage start is the first failed run", state["fetch_outage"]["since"] == t0.isoformat())
check("alert not marked delivered while SMTP is down",
      state["fetch_outage"]["alerted"] is False and sent == [])

# ── 4. Recovery: first good run reports the blind period ──────────────────────
r = sm.track_fetch_health(state, set(), t0 + timedelta(hours=3))   # SMTP still down
check("recovery notice stays pending when it cannot be sent",
      r is False and "fetch_outage" in state and sent == [])
smtp_up = True
r = sm.track_fetch_health(state, set(), t0 + timedelta(hours=4))
check("recovery notice sent once email works",
      len(sent) == 1 and "was blind for 3 run(s)" in sent[0])
check("outage cleared after the notice is delivered", "fetch_outage" not in state)
sm.track_fetch_health(state, set(), t0 + timedelta(hours=5))
check("no repeat notice on later good runs", len(sent) == 1)

# ── 5. Total outage with SMTP up: one alert, not one per hour ─────────────────
sent.clear()
state = {}
for i in range(3):
    sm.track_fetch_health(state, ALL, t0 + timedelta(hours=i))
check("one alert for the whole outage",
      len(sent) == 1 and "ALL SOURCES FAILED" in sent[0])
sm.track_fetch_health(state, set(), t0 + timedelta(hours=3))
check("recovery notice follows", len(sent) == 2 and "now recovered" in sent[1])

# ── 6. Partial failure: no outage, streak kept, shown in the digest ───────────
sent.clear()
state = {}
for i in range(4):
    r = sm.track_fetch_health(state, {"Krebs"}, t0 + timedelta(hours=i))
check("partial failure is not an outage", r is False and "fetch_outage" not in state and sent == [])
check("per-source streak counted", state["fetch_failures"]["Krebs"]["runs"] == 4)
ledger = {"counts": {"live_act": 0, "live_low": 0, "unverified": 0}, "errors": []}
sm.reconcile.render_report = lambda *a, **k: "(ledger)"
subject, text = sm.build_digest(state, ledger, None)
check("digest flags the failing source",
      subject.startswith("⚠️") and "SOURCES FAILING" in text and "Krebs: 4 run(s)" in text)
sm.track_fetch_health(state, set(), t0 + timedelta(hours=4))
subject, text = sm.build_digest(state, ledger, None)
check("streak and digest warning clear when the source answers",
      state["fetch_failures"] == {} and "SOURCES FAILING" not in text and not subject.startswith("⚠️"))

print()
if failures:
    print(f"{len(failures)} FAILED")
    sys.exit(1)
print("all passed")
