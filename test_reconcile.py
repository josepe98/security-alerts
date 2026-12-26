#!/Users/erikjosephson/.venv/bin/python
"""Tests for reconcile.py — the advisory ledger.

Builds throwaway projects, triage files and a pre-seeded advisory-range cache
in a temp dir, so it needs no network, no credentials and touches nothing real.

Run directly: ~/.venv/bin/python test_reconcile.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import reconcile as rc

failures = []


def check(desc, cond):
    print(("PASS" if cond else "FAIL") + f": {desc}")
    if not cond:
        failures.append(desc)


def lock(path: Path, pkgs: dict, direct=(), dev=()):
    """Write a v3 package-lock.json. pkgs = {name: version}."""
    path.parent.mkdir(parents=True, exist_ok=True)
    packages = {"": {"dependencies": {n: "*" for n in direct}}}
    for name, ver in pkgs.items():
        packages[f"node_modules/{name}"] = {"version": ver, **({"dev": True} if name in dev else {})}
    path.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))


def triage(tdir: Path, ghsa: str, title: str, status="⚠️ Exposed", resolution=rc.RESOLUTION_STUB,
           detected="2026-12-01"):
    f = tdir / f"ghsa_{ghsa}.md"
    f.write_text(f"""# {title}

**Advisory ID:** ghsa:{ghsa}
**Date reviewed:** {detected}
**Source:** GitHub Advisory · **Severity:** HIGH
**Status:** {status} · **Confidence:** HIGH

## Summary

text

## Resolution

{resolution}

## References

- https://github.com/advisories/{ghsa}
""")
    return f


def adv(ghsa, sev, vulns):
    return {"ghsa": ghsa, "severity": sev, "withdrawn": False, "fetched": "2099-01-01",
            "vulns": [{"eco": e, "name": n, "range": r, "patched": p} for e, n, r, p in vulns]}


G = {k: f"GHSA-{k}{k}{k}{k}-aaaa-bbbb" for k in "123456789"}

with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    tdir = tmp / "triage"
    tdir.mkdir()

    # ── Projects ──────────────────────────────────────────────────────────────
    app = tmp / "app"                                   # git repo, frontend tracked, root lock untracked
    lock(app / "frontend" / "package-lock.json",
         {"vite": "8.3.6", "axios": "1.0.0", "cross-spawn": "7.0.6", "minimatch": "3.0.0",
          "brace-expansion": "5.0.12", "left-pad": "1.0.0", "jsdom": "1.0.0"},
         direct=("vite", "axios"), dev=("cross-spawn", "minimatch", "jsdom"))
    (app / "frontend" / "vite.config.js").write_text("export default { server: { host: true, port: 1 } }")
    lock(app / "package-lock.json", {"axios": "1.0.0"}, direct=("axios",))
    (app / ".github").mkdir()
    (app / ".github" / "dependabot.yml").write_text(
        "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /frontend\n")
    subprocess.run(["git", "init", "-q", str(app)], check=True)
    subprocess.run(["git", "-C", str(app), "add", "frontend/package-lock.json"], check=True)

    tool = tmp / "tool"                                 # localhost-only vite, python reqs
    lock(tool / "package-lock.json", {"vite": "8.3.6"}, direct=("vite",), dev=("vite",))
    (tool / "vite.config.js").write_text("export default { server: { port: 2 } }")
    (tool / "requirements.txt").write_text("PyJWT==2.12.1\nrequests>=2.0  # unpinned\n")
    subprocess.run(["git", "init", "-q", str(tool)], check=True)
    subprocess.run(["git", "-C", str(tool), "add", "package-lock.json", "requirements.txt"], check=True)

    plist = tmp / "projects.json"
    plist.write_text(json.dumps({"repos": ["app", "tool"], "paths": {"app": str(app), "tool": str(tool)}}))
    stack = tmp / "stack.yaml"
    stack.write_text(f"project_list_file: {plist}\n")

    rc.STACK_FILE, rc.TRIAGE_DIR = stack, tdir
    rc.LEDGER_FILE, rc.RANGES_FILE = tdir / "ledger.json", tdir / "advisory_ranges.json"

    # ── Advisories (pre-seeded cache: no network) ─────────────────────────────
    advs = [
        adv(G["1"], "CRITICAL", [("npm", "vite", ">= 8.0.0, < 8.3.7", "8.3.7")]),
        adv(G["2"], "HIGH",     [("npm", "axios", "< 1.2.0", "1.2.0")]),
        adv(G["3"], "CRITICAL", [("npm", "cross-spawn", ">= 7.0.0, < 7.1.0", "7.1.0"),
                                 ("npm", "cross-spawn", "< 6.0.7", "6.0.7")]),
        adv(G["4"], "HIGH",     [("npm", "minimatch", "< 3.1.0", "3.1.0")]),
        adv(G["5"], "HIGH",     [("npm", "brace-expansion", "< 1.1.18", "1.1.18"),
                                 ("npm", "brace-expansion", ">= 4.0.0, < 5.0.9", "5.0.9")]),
        adv(G["6"], "MEDIUM",   [("pypi", "PyJWT", "< 2.13.0", "2.13.0")]),
        adv(G["7"], "HIGH",     [("pypi", "requests", "< 2.40.0", "2.40.0")]),
        adv(G["8"], "CRITICAL", [("npm", "jsdom", "< 2.0.0", "2.0.0")]),
        adv(G["9"], "HIGH",     [("npm", "left-pad", "< 2.0.0", "2.0.0")]),
    ]
    rc.RANGES_FILE.write_text(json.dumps(
        {"advisories": {a["ghsa"]: a for a in advs}, "cve_index": {}, "missing": {}}))

    f_vite  = triage(tdir, G["1"], "Vite: Network-exposed development server permits remote code execution")
    f_axios = triage(tdir, G["2"], "axios: something bad")
    triage(tdir, G["3"], "cross-spawn: Command injection on Windows when spawning batch files")
    triage(tdir, G["4"], "minimatch: ReDoS")
    f_brace = triage(tdir, G["5"], "brace-expansion: DoS", resolution="Erik: upgraded by hand on 2026-12-02.")
    triage(tdir, G["6"], "PyJWT: forged tokens", resolution="Accepted: internal tool only (2026-12-02)")
    triage(tdir, G["7"], "requests: leak")
    triage(tdir, G["8"], "jsdom: RCE in test runner")
    f_pad = triage(tdir, G["9"], "left-pad: bad padding", status="✅ Not affected",
                   resolution="Not reachable: never imported, grep clean (2026-12-03)")
    f_nocache = triage(tdir, "GHSA-zzzz-zzzz-zzzz", "mystery: exposed but uncached")
    triage(tdir, "GHSA-yyyy-yyyy-yyyy", "never exposed, uncached", status="✅ Not installed")

    # ── Run 1 ─────────────────────────────────────────────────────────────────
    led = rc.run(fetch=False)
    A = led["alerts"]
    hit = lambda g, label: next(h for h in A[g]["hits"] if h["label"] == label)

    check("shared project list drives the scan (2 projects)", led["projects"] == ["app", "tool"])
    check("vite is live", A[G["1"]]["state"] == "live")
    check("vite with host:true → network-exposed, act, cooldown-exempt",
          hit(G["1"], "app/frontend")["tags"] == ["network-exposed"]
          and hit(G["1"], "app/frontend")["priority"] == "act"
          and hit(G["1"], "app/frontend")["cooldown_exempt"] is True)
    check("vite without host → dev-server-local, low, not exempt",
          "dev-server-local" in hit(G["1"], "tool")["tags"]
          and hit(G["1"], "tool")["priority"] == "low"
          and hit(G["1"], "tool")["cooldown_exempt"] is False)
    check("alert priority is the highest of its hits", A[G["1"]]["priority"] == "act")
    check("live since = date detected on first reconcile", A[G["1"]]["since"] == "2026-12-01")
    check("tracked lockfile → act; untracked root lockfile → low (untracked-manifest)",
          hit(G["2"], "app/frontend")["priority"] == "act"
          and "untracked-manifest" in hit(G["2"], "app")["tags"]
          and hit(G["2"], "app")["priority"] == "low")
    check("Windows-only CRITICAL → low", A[G["3"]]["priority"] == "low"
          and "windows-only" in A[G["3"]]["tags"])
    check("fix version comes from the matching branch row (7.1.0, not 6.0.7)",
          hit(G["3"], "app/frontend")["fix"] == "7.1.0")
    check("dev-only HIGH → low", A[G["4"]]["priority"] == "low" and "dev-only" in A[G["4"]]["tags"])
    check("dev-only CRITICAL stays act", A[G["8"]]["priority"] == "act")
    check("multi-branch range: 5.0.12 is outside every row → cleared", A[G["5"]]["state"] == "cleared")
    check("Accepted mark → accepted, still tracked", A[G["6"]]["state"] == "accepted")
    check("unpinned requirement with no venv → unverified, never cleared",
          A[G["7"]]["state"] == "unverified")
    check("never-exposed advisory that is live now → live + regressed, demoted by Not reachable",
          A[G["9"]]["state"] == "live" and A[G["9"]]["regressed"] is True
          and A[G["9"]]["priority"] == "low" and "not-reachable" in A[G["9"]]["tags"])
    check("exposed advisory with no ranges → unverified (unknown is not safe)",
          A["GHSA-zzzz-zzzz-zzzz"]["state"] == "unverified")
    check("never-exposed advisory with no ranges → counted unchecked, not listed",
          "GHSA-yyyy-yyyy-yyyy" not in A and led["counts"]["unchecked"] == 1)
    check("coverage gap: untracked root lockfile reported",
          any("app: package-lock.json" in g and "not tracked" in g for g in led["coverage_gaps"]))
    check("coverage gap: repo with no dependabot.yml reported",
          any(g.startswith("tool:") and "no .github/dependabot.yml" in g for g in led["coverage_gaps"]))
    check("covered directory is not a gap",
          not any("frontend/package-lock.json" in g for g in led["coverage_gaps"]))

    check("Current line written under Status", "**Current:** ⚠️ Live since 2026-12-01" in f_vite.read_text())
    check("cleared: human-written Resolution is preserved",
          "Erik: upgraded by hand on 2026-12-02." in f_brace.read_text()
          and "Cleared automatically" not in f_brace.read_text()
          and "**Current:** ✅ Cleared" in f_brace.read_text())
    check("ledger.json written", rc.LEDGER_FILE.exists())

    # ── Cooldown exemption ────────────────────────────────────────────────────
    ex = rc._cli_exempt
    check("exempt: named fix for live CRITICAL act hit", ex(led, "app", "vite", "8.3.7").startswith("EXEMPT:"))
    check("not exempt: newer than the named fix", ex(led, "app", "vite", "8.4.0").startswith("NOT EXEMPT:"))
    check("not exempt: same advisory, repo where it is low priority",
          ex(led, "tool", "vite", "8.3.7").startswith("NOT EXEMPT:"))
    check("not exempt: Windows-only (low priority)", ex(led, "app", "cross-spawn", "7.1.0").startswith("NOT EXEMPT:"))
    check("not exempt: package with no live advisory", ex(led, "app", "react", "19.0.0").startswith("NOT EXEMPT:"))

    # ── Per-repo report ───────────────────────────────────────────────────────
    rep_tool = rc.render_report(led, repo="tool")
    check("repo report: vite is LOW for tool (its own hit), and app's hit is not shown",
          "0 to act on" in rep_tool and "app/frontend" not in rep_tool and "in tool (" in rep_tool)

    # ── Run 2: nothing changed → no file rewrites ─────────────────────────────
    before = f_vite.read_text()
    led2 = rc.run(fetch=False)
    check("idempotent: second run updates no triage files", led2["counts"]["triage_files_updated"] == 0
          and f_vite.read_text() == before)

    # ── Run 3: lockfile fixed → cleared, stub filled, since = today ───────────
    lock(app / "frontend" / "package-lock.json",
         {"vite": "8.3.7", "axios": "1.2.0", "cross-spawn": "7.1.2", "minimatch": "3.1.5",
          "brace-expansion": "5.0.12", "left-pad": "1.0.0", "jsdom": "2.0.0"},
         direct=("vite", "axios"), dev=("cross-spawn", "minimatch", "jsdom"))
    led3 = rc.run(fetch=False)
    A3 = led3["alerts"]
    check("after the bump: vite still live in tool only",
          A3[G["1"]]["state"] == "live" and [h["label"] for h in A3[G["1"]]["hits"]] == ["tool"]
          and A3[G["1"]]["priority"] == "low")
    check("after the bump: jsdom cleared with today's date",
          A3[G["8"]]["state"] == "cleared" and A3[G["8"]]["since"] == rc.date.today().isoformat())
    jsdom_text = (tdir / f"ghsa_{G['8']}.md").read_text()
    check("cleared: untouched Resolution stub is filled with evidence",
          "Cleared automatically" in jsdom_text and "jsdom 2.0.0" in jsdom_text
          and rc.RESOLUTION_STUB not in jsdom_text)
    check("axios: tracked copy fixed, untracked root copy keeps it live but low",
          A3[G["2"]]["state"] == "live" and A3[G["2"]]["priority"] == "low")

    # ── Notes and marks ───────────────────────────────────────────────────────
    rc.append_resolution(f_axios, "2026-12-25 — housekeeping: PR opened")
    check("note replaces the stub", "housekeeping: PR opened" in f_axios.read_text()
          and rc.RESOLUTION_STUB not in f_axios.read_text())
    rc.append_resolution(f_brace, "2026-12-25 — second note")
    check("note appends after human text", f_brace.read_text().index("upgraded by hand")
          < f_brace.read_text().index("second note"))

    # ── Fail loud ─────────────────────────────────────────────────────────────
    plist.write_text(json.dumps({"repos": []}))
    try:
        rc.run(fetch=False)
        check("empty project list raises", False)
    except RuntimeError:
        check("empty project list raises", True)
    empty = tmp / "empty"
    empty.mkdir()
    plist.write_text(json.dumps({"repos": ["empty"], "paths": {"empty": str(empty)}}))
    try:
        rc.run(fetch=False)
        check("no lockfiles anywhere raises (never 'all cleared')", False)
    except RuntimeError:
        check("no lockfiles anywhere raises (never 'all cleared')", True)

print()
if failures:
    print(f"{len(failures)} FAILED")
    sys.exit(1)
print("all passed")
