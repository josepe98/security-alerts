#!/Users/erikjosephson/.venv/bin/python
"""
Advisory ledger — deterministic reconcile of triage files against lockfiles.

The scanner (security_monitor.py) writes one triage file per advisory and never
looks at it again; housekeeping fixes dependencies and never reports back. This
module is the shared ledger between them. No LLM, no SMTP, no secrets needed.

Each run:
  1. Reads the shared project list (stack.yaml → project_list_file, else
     project_paths).
  2. Scans every lockfile / requirements file for pinned versions.
  3. For every triage file that names a GitHub advisory, compares those pins
     against the advisory's official affected ranges (cached in
     triage/advisory_ranges.json).
  4. Classifies each advisory: live / accepted / unverified / cleared / watch.
  5. Tags live hits that cannot bite (Windows-only, dev-only, local dev server,
     untracked local manifest, manual "Not reachable:") and sets a priority.
  6. Writes triage/ledger.json and a **Current:** line into each triage file
     whose state changed.

"Unknown" is never "safe": an advisory that was exposed and can no longer be
checked is reported as unverified, and every error is carried in the ledger.

Usage:
  reconcile.py run [--dry-run] [--no-fetch]   reconcile and print the report
  reconcile.py report [--repo NAME]           print the report from a fresh run
  reconcile.py live --repo NAME               live advisories for one repo
  reconcile.py exempt --repo NAME PKG TARGET  may TARGET skip the 14-day soak?
  reconcile.py note ID TEXT                   append a dated Resolution note
  reconcile.py mark ID --not-reachable TEXT   demote: vulnerable code unused
  reconcile.py mark ID --accept TEXT          accept the risk (stays tracked)

Exit codes: 0 ok · 1 ran but with errors (ledger degraded) · 2 could not run.
"""

import fnmatch
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

BASE_DIR    = Path(__file__).parent
STACK_FILE  = BASE_DIR / "stack.yaml"
TRIAGE_DIR  = BASE_DIR / "triage"
LEDGER_FILE = TRIAGE_DIR / "ledger.json"
RANGES_FILE = TRIAGE_DIR / "advisory_ranges.json"

GIT_BIN = "/usr/bin/git"

# Directories never descended into when looking for manifests.
SKIP_DIRS = {
    "node_modules", ".git", "venv", ".venv", ".claude", "dist", "build",
    "site-packages", ".vite", "__pycache__", ".next", ".vercel", "coverage",
}
MAX_DEPTH = 4

# Live or unverified advisories have their ranges re-fetched this often, so an
# amended advisory (new affected branch, corrected fix version) is picked up.
RANGE_REFRESH_DAYS = 7

GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}")
CVE_RE  = re.compile(r"CVE-\d{4}-\d{4,}")

ECO_FROM_GITHUB = {"npm": "npm", "pip": "pypi"}
ECO_TO_DEPENDABOT = {"npm": "npm", "pypi": "pip"}

# Tags that make a live hit low priority on their own.
DEMOTING_TAGS = {"windows-only", "dev-server-local", "not-reachable", "untracked-manifest"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
COOLDOWN_EXEMPT_SEVERITIES = {"CRITICAL", "HIGH"}


class RateLimited(Exception):
    pass


# ── Shared project list ───────────────────────────────────────────────────────
def load_projects(stack_file: Path | None = None) -> list[tuple[str, Path]]:
    """[(name, path)] for every project both tools cover.

    stack.yaml `project_list_file` points at the list housekeeping also reads
    (~/.claude/scripts/projects.json). `project_paths` is the fallback for a
    standalone install. Raises if neither yields a project — an empty list
    would make every advisory look "not installed".
    """
    cfg = yaml.safe_load((stack_file or STACK_FILE).read_text()) or {}
    list_file = cfg.get("project_list_file")
    if list_file:
        data = json.loads(Path(list_file).expanduser().read_text())
        names = data["repos"]
        paths = data.get("paths", {})
        projects = [(n, Path(paths.get(n, f"~/{n}")).expanduser()) for n in names]
    else:
        projects = [(Path(p).expanduser().name, Path(p).expanduser())
                    for p in cfg.get("project_paths", [])]
    if not projects:
        raise RuntimeError("project list is empty (stack.yaml project_list_file / project_paths)")
    return projects


def project_paths(stack_file: Path | None = None) -> list[str]:
    """Project paths as strings — drop-in for stack.yaml's project_paths."""
    return [str(p) for _, p in load_projects(stack_file)]


# ── Lockfile scan ─────────────────────────────────────────────────────────────
def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _walk_manifests(root: Path):
    """Yield manifest paths under root, pruning SKIP_DIRS, to MAX_DEPTH."""
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if len(Path(dirpath).parts) - root_depth >= MAX_DEPTH:
            dirnames[:] = []
        for fn in filenames:
            if (fn in ("package-lock.json", "poetry.lock", "uv.lock", "pyproject.toml")
                    or re.fullmatch(r"requirements[^/]*\.txt", fn)):
                yield Path(dirpath) / fn


def _git_tracked(project: Path, file: Path) -> bool | None:
    """True/False if git tracks the file; None if that cannot be determined."""
    try:
        r = subprocess.run(
            [GIT_BIN, "-C", str(project), "ls-files", "--error-unmatch",
             str(file.relative_to(project))],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        return None
    if r.returncode == 0:
        return True
    if "did not match" in r.stderr or "pathspec" in r.stderr:
        return False
    return None  # not a git repo, or git failed


def _venv_version(search_dirs: list[Path], name: str) -> str | None:
    """Installed version of a Python package from a local virtualenv, if any."""
    want = _norm_pypi(name)
    for d in search_dirs:
        for venv in (".venv", "venv"):
            for sp in (d / venv / "lib").glob("python*/site-packages"):
                for info in sp.glob("*.dist-info"):
                    m = re.match(r"(.+?)-(\d[^-]*)\.dist-info$", info.name)
                    if m and _norm_pypi(m.group(1)) == want:
                        return m.group(2)
    return None


def _parse_package_lock(lock: Path) -> dict[str, list[dict]]:
    data = json.loads(lock.read_text())
    pkgs: dict[str, list[dict]] = {}
    direct: set[str] = set()
    root = data.get("packages", {}).get("", {})
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        direct.update(k.lower() for k in root.get(section, {}))
    if not direct:
        pj = lock.parent / "package.json"
        if pj.exists():
            try:
                pjd = json.loads(pj.read_text())
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    direct.update(k.lower() for k in pjd.get(section, {}))
            except Exception:
                pass

    if data.get("lockfileVersion", 1) >= 2:
        for key, val in data.get("packages", {}).items():
            if "node_modules/" not in key or not val.get("version"):
                continue
            name = key.split("node_modules/")[-1].lower()
            top_level = key == f"node_modules/{key.split('node_modules/')[-1]}"
            pkgs.setdefault(name, []).append({
                "version": val["version"], "dev": bool(val.get("dev")),
                "direct": top_level and name in direct, "pinned": True,
            })
    else:
        def collect(deps: dict, depth: int) -> None:
            for name, info in deps.items():
                if info.get("version"):
                    pkgs.setdefault(name.lower(), []).append({
                        "version": info["version"], "dev": bool(info.get("dev")),
                        "direct": depth == 0 and name.lower() in direct, "pinned": True,
                    })
                if "dependencies" in info:
                    collect(info["dependencies"], depth + 1)
        collect(data.get("dependencies", {}), 0)
    return pkgs


_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _parse_requirement(line: str) -> tuple[str, str | None] | None:
    """(name, exact_version_or_None) from one requirement spec, or None."""
    line = line.split("#", 1)[0].split(";", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http:", "https:", ".", "/")):
        return None
    m = _REQ_LINE.match(line)
    if not m:
        return None
    spec = m.group(2).strip()
    exact = re.fullmatch(r"===?\s*([^\s,]+)", spec)
    return _norm_pypi(m.group(1)), (exact.group(1) if exact else None)


def _python_entries(specs: list[tuple[str, str | None]], search_dirs: list[Path]) -> dict[str, list[dict]]:
    pkgs: dict[str, list[dict]] = {}
    for name, version in specs:
        entry = {"version": version, "dev": False, "direct": True, "pinned": version is not None}
        if version is None:
            v = _venv_version(search_dirs, name)
            if v:
                entry.update(version=v, source="venv")
        pkgs.setdefault(name, []).append(entry)
    return pkgs


def _parse_python_manifest(file: Path, project: Path) -> dict[str, list[dict]]:
    search_dirs = [file.parent] if file.parent == project else [file.parent, project]
    if file.name in ("poetry.lock", "uv.lock"):
        pkgs: dict[str, list[dict]] = {}
        for block in re.split(r"\[\[package\]\]", file.read_text())[1:]:
            n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
            v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
            if n and v:
                pkgs.setdefault(_norm_pypi(n.group(1)), []).append(
                    {"version": v.group(1), "dev": False, "direct": False, "pinned": True})
        return pkgs
    if file.name == "pyproject.toml":
        data = tomllib.loads(file.read_text())
        specs = []
        for dep in data.get("project", {}).get("dependencies", []) or []:
            p = _parse_requirement(dep)
            if p:
                specs.append(p)
        for name, spec in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}).items():
            if name.lower() != "python":
                exact = spec if isinstance(spec, str) and re.fullmatch(r"\d[^\s,*^~<>=]*", spec) else None
                specs.append((_norm_pypi(name), exact))
        return _python_entries(specs, search_dirs)
    specs = [p for line in file.read_text().splitlines() if (p := _parse_requirement(line))]
    return _python_entries(specs, search_dirs)


def _dependabot_entries(project: Path) -> list[tuple[str, str]] | None:
    """[(ecosystem, directory-glob)] from .github/dependabot.yml; None if absent."""
    f = project / ".github" / "dependabot.yml"
    if not f.exists():
        f = project / ".github" / "dependabot.yaml"
    if not f.exists():
        return None
    data = yaml.safe_load(f.read_text()) or {}
    out = []
    for u in data.get("updates", []) or []:
        eco = u.get("package-ecosystem", "")
        dirs = ([u["directory"]] if u.get("directory") else []) + list(u.get("directories", []) or [])
        for d in dirs:
            out.append((eco, "/" + d.strip("/")))
    return out


def scan_locations(projects: list[tuple[str, Path]], errors: list[str]) -> list[dict]:
    """One entry per manifest file that pins versions.

    {project, label, dir, file, eco, tracked, dependabot, packages:{name:[entry]}}
    dependabot: True = a dependabot.yml entry covers this directory,
                False = dependabot.yml exists but has no entry for it,
                None  = repo has no dependabot.yml.
    """
    locations = []
    for name, root in projects:
        if not root.exists():
            errors.append(f"project path missing: {root}")
            continue
        try:
            dep_entries = _dependabot_entries(root)
        except Exception as e:
            dep_entries = None
            errors.append(f"{name}: could not parse dependabot.yml: {e}")
        for file in sorted(_walk_manifests(root)):
            eco = "npm" if file.name == "package-lock.json" else "pypi"
            try:
                packages = (_parse_package_lock(file) if eco == "npm"
                            else _parse_python_manifest(file, root))
            except Exception as e:
                errors.append(f"could not parse {file}: {e}")
                continue
            if not packages:
                continue
            rel = file.parent.relative_to(root)
            rel_dir = "/" if rel == Path(".") else "/" + rel.as_posix()
            covered = None
            if dep_entries is not None:
                covered = any(e == ECO_TO_DEPENDABOT[eco] and fnmatch.fnmatch(rel_dir, d)
                              for e, d in dep_entries)
            locations.append({
                "project": name,
                "label": name if rel == Path(".") else f"{name}/{rel.as_posix()}",
                "dir": str(file.parent),
                "file": str(file.relative_to(root)),
                "eco": eco,
                "tracked": _git_tracked(root, file),
                "dependabot": covered,
                "packages": packages,
            })
    return locations


def coverage_gaps(locations: list[dict]) -> list[str]:
    """Manifests Dependabot cannot see, or will not open update PRs for."""
    gaps = []
    for loc in locations:
        where = f"{loc['project']}: {loc['file']}"
        if loc["tracked"] is False:
            gaps.append(f"{where} — not tracked in git (Dependabot cannot see it; local only)")
        elif loc["tracked"] is None:
            gaps.append(f"{where} — git tracking unknown (not a git repo, or git failed)")
        elif loc["dependabot"] is None:
            gaps.append(f"{where} — repo has no .github/dependabot.yml (alerts only, no update PRs)")
        elif loc["dependabot"] is False:
            gaps.append(f"{where} — no dependabot.yml entry for this directory (alerts only, no update PRs)")
    return gaps


# ── Advisory ranges (GitHub Advisory Database, cached) ────────────────────────
def _http_json(url: str, token: str | None):
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "security-alerts-reconcile",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code in (403, 429) and (e.headers.get("x-ratelimit-remaining") == "0" or e.code == 429):
            raise RateLimited(f"GitHub API rate limit hit ({e.code})") from e
        if e.code == 404:
            return None
        raise


def _shape_advisory(item: dict) -> dict:
    return {
        "ghsa": item["ghsa_id"],
        "severity": (item.get("severity") or "unknown").upper(),
        "withdrawn": bool(item.get("withdrawn_at")),
        "vulns": [
            {"eco": ECO_FROM_GITHUB.get((v.get("package") or {}).get("ecosystem", "").lower(),
                                        (v.get("package") or {}).get("ecosystem", "").lower()),
             "name": (v.get("package") or {}).get("name", ""),
             "range": v.get("vulnerable_version_range") or "",
             "patched": v.get("first_patched_version")}
            for v in item.get("vulnerabilities", []) if (v.get("package") or {}).get("name")
        ],
        "fetched": date.today().isoformat(),
    }


def fetch_advisory(ghsa: str | None, cve: str | None, token: str | None) -> dict | None:
    """Advisory record, or None if GitHub has no such advisory. Raises on error."""
    if ghsa:
        item = _http_json(f"https://api.github.com/advisories/{ghsa}", token)
        return _shape_advisory(item) if item else None
    items = _http_json(f"https://api.github.com/advisories?cve_id={cve}", token)
    return _shape_advisory(items[0]) if items else None


def load_ranges() -> dict:
    if RANGES_FILE.exists():
        return json.loads(RANGES_FILE.read_text())
    return {"advisories": {}, "cve_index": {}, "missing": {}}


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + f".tmp{os.getpid()}")
    tmp.write_text(text)
    os.replace(tmp, path)


# ── Triage files ──────────────────────────────────────────────────────────────
_SECTION = r"## {name}\s*\n(.*?)(?=\n## |\Z)"
RESOLUTION_STUB = "_No action taken yet._"
ACCEPT_RE = re.compile(r"^\s*\**\s*(?:won'?t fix|accepted)\b", re.I | re.M)
NOT_REACHABLE_RE = re.compile(r"^\s*\**\s*not reachable\s*:", re.I | re.M)
CURRENT_RE = re.compile(r"\n\n\*\*Current:\*\*[^\n]*")
STATUS_RE = re.compile(r"^\*\*Status:\*\*[^\n]*", re.M)


def parse_triage(path: Path) -> dict:
    text = path.read_text()
    first = text.split("\n", 1)[0]
    field = lambda pat: (m.group(1).strip() if (m := re.search(pat, text)) else "")
    id_line = field(r"\*\*Advisory ID:\*\*\s*([^\n]*)")
    refs = (m.group(1) if (m := re.search(_SECTION.format(name="References"), text, re.S)) else "")
    resolution = (m.group(1).strip() if (m := re.search(_SECTION.format(name="Resolution"), text, re.S)) else "")

    ghsa = next((m.group(0) for src in (id_line, path.name, refs) if (m := GHSA_RE.search(src))), None)
    cve = next((m.group(0) for src in (path.name, id_line, refs) if (m := CVE_RE.search(src))), None)
    status = field(r"\*\*Status:\*\*\s*([^·\n]*)")
    return {
        "file": path.name,
        "title": first.lstrip("# ").strip(),
        "ghsa": ghsa,
        "cve": cve,
        "status": status,
        "detected": field(r"\*\*Date reviewed:\*\*\s*(\d{4}-\d{2}-\d{2})"),
        "was_exposed": "Exposed" in status or "Exposure uncertain" in status,
        "accepted": bool(ACCEPT_RE.search(resolution)),
        "not_reachable": bool(NOT_REACHABLE_RE.search(resolution)),
        "resolution_is_stub": (not resolution) or RESOLUTION_STUB in resolution,
    }


def write_current(path: Path, current: str, cleared_note: str | None) -> bool:
    """Set the **Current:** line (and fill an untouched Resolution stub when
    cleared). Returns True if the file changed. Never edits human-written text."""
    text = path.read_text()
    new = CURRENT_RE.sub("", text)
    m = STATUS_RE.search(new)
    if m:
        new = new[:m.end()] + f"\n\n**Current:** {current}" + new[m.end():]
    else:
        head, sep, rest = new.partition("\n")
        new = f"{head}\n\n**Current:** {current}{sep}{rest}"
    if cleared_note and RESOLUTION_STUB in new:
        new = new.replace(RESOLUTION_STUB, cleared_note, 1)
    if new == text:
        return False
    path.write_text(new)
    return True


def append_resolution(path: Path, line: str) -> None:
    text = path.read_text()
    m = re.search(_SECTION.format(name="Resolution"), text, re.S)
    if not m:
        text = text.rstrip("\n") + f"\n\n## Resolution\n\n{line}\n"
    else:
        body = m.group(1).strip()
        body = line if (not body or RESOLUTION_STUB in body) else f"{body}\n\n{line}"
        text = text[:m.start(1)] + "\n" + body + "\n" + text[m.end(1):]
    path.write_text(text)


def find_triage_file(ident: str) -> Path:
    """Triage file for a GHSA / CVE id or a filename."""
    direct = TRIAGE_DIR / ident
    if direct.exists():
        return direct
    matches = [p for p in TRIAGE_DIR.glob("*.md")
               if ident in p.name or ident in p.read_text()[:600]]
    if len(matches) != 1:
        raise SystemExit(f"LEDGER ERROR: {len(matches)} triage files match '{ident}' (need exactly 1)")
    return matches[0]


# ── Evaluation ────────────────────────────────────────────────────────────────
def _spec(range_str: str) -> SpecifierSet | None:
    # GitHub writes exact matches as "= 1.2.3"; PEP 440 needs "==".
    try:
        return SpecifierSet(re.sub(r"(?<![<>=!])=(?!=)", "==", range_str), prereleases=True)
    except InvalidSpecifier:
        return None


def _vite_host_exposed(loc_dir: str) -> bool:
    d = Path(loc_dir)
    for cfg in d.glob("vite.config.*"):
        try:
            if re.search(r"""\bhost\s*:\s*(true|['"]0\.0\.0\.0['"])""", cfg.read_text()):
                return True
        except Exception:
            pass
    pj = d / "package.json"
    if pj.exists():
        try:
            scripts = json.loads(pj.read_text()).get("scripts", {})
            if any("--host" in str(v) for v in scripts.values()):
                return True
        except Exception:
            pass
    return False


def hit_tags(title: str, pkg: str, loc: dict, entry: dict, not_reachable: bool) -> list[str]:
    tags = []
    if re.search(r"(?<!non-)\bWindows\b", title) and sys.platform != "win32":
        tags.append("windows-only")
    if entry.get("dev"):
        tags.append("dev-only")
    if not entry.get("direct"):
        tags.append("transitive")
    if loc["tracked"] is False:
        tags.append("untracked-manifest")
    if pkg == "vite" and re.search(r"dev(elopment)? server|network-exposed|server\.fs|\bserver\b", title, re.I):
        tags.append("network-exposed" if _vite_host_exposed(loc["dir"]) else "dev-server-local")
    if not_reachable:
        tags.append("not-reachable")
    return tags


def hit_priority(tags: list[str], severity: str) -> str:
    if DEMOTING_TAGS.intersection(tags):
        return "low"
    if "dev-only" in tags and severity != "CRITICAL" and "network-exposed" not in tags:
        return "low"
    return "act"


def evaluate(adv: dict, triage: dict, locations: list[dict]) -> dict:
    """Compare one advisory's ranges against every scanned location."""
    live, safe, unknown = [], [], []
    seen = set()
    for v in adv["vulns"]:
        spec = _spec(v["range"])
        name = v["name"].lower() if v["eco"] == "npm" else _norm_pypi(v["name"])
        for loc in locations:
            if loc["eco"] != v["eco"]:
                continue
            for entry in loc["packages"].get(name, []):
                base = {"pkg": name, "version": entry["version"], "label": loc["label"],
                        "project": loc["project"], "dir": loc["dir"], "file": loc["file"], "eco": v["eco"],
                        # "venv": the manifest does not pin it; this is the locally installed copy
                        "source": entry.get("source", "lockfile")}
                key = (name, entry["version"], loc["label"], loc["file"], v["range"])
                if key in seen:
                    continue
                seen.add(key)
                in_range: bool | None = None
                if entry["version"] is None:
                    base["why"] = "requirement is not pinned and no local virtualenv has it"
                elif spec is None:
                    base["why"] = f"unparseable affected range '{v['range']}'"
                else:
                    try:
                        in_range = Version(entry["version"]) in spec
                    except InvalidVersion:
                        base["why"] = f"unparseable version '{entry['version']}'"
                if in_range is None:
                    unknown.append(base)
                elif in_range:
                    tags = hit_tags(triage["title"], name, loc, entry, triage["not_reachable"])
                    prio = hit_priority(tags, adv["severity"])
                    live.append({**base, "fix": v["patched"], "range": v["range"], "tags": tags,
                                 "priority": prio,
                                 "cooldown_exempt": bool(v["patched"]) and prio == "act"
                                                    and adv["severity"] in COOLDOWN_EXEMPT_SEVERITIES})
                else:
                    safe.append(base)
    # A version can sit inside one range row and outside another; live wins, and
    # a location already counted live or safe for a package is not also unknown.
    live_keys = {(h["pkg"], h["version"], h["label"], h["file"]) for h in live}
    safe = [h for h in safe if (h["pkg"], h["version"], h["label"], h["file"]) not in live_keys]
    return {"live": live, "safe": safe, "unknown": unknown}


def _fmt_versions(hits: list[dict], limit: int = 6) -> str:
    by = {}
    for h in hits:
        by.setdefault(f"{h['pkg']} {h['version']}", []).append(h["label"])
    parts = [f"{k} in {', '.join(sorted(set(v)))}" for k, v in sorted(by.items())]
    more = f" (+{len(parts) - limit} more)" if len(parts) > limit else ""
    return "; ".join(parts[:limit]) + more


def run(dry_run: bool = False, fetch: bool = True, token: str | None = None) -> dict:
    """Reconcile everything. Returns the ledger (also written unless dry_run)."""
    today = date.today().isoformat()
    errors: list[str] = []
    token = token or os.environ.get("GITHUB_TOKEN") or None

    projects = load_projects()
    locations = scan_locations(projects, errors)
    if not locations:
        raise RuntimeError("no lockfiles or requirement files found in any project — refusing to "
                           "reconcile against nothing (every advisory would look cleared)")

    prev = {}
    if LEDGER_FILE.exists():
        try:
            prev = json.loads(LEDGER_FILE.read_text()).get("alerts", {})
        except Exception as e:
            errors.append(f"previous ledger unreadable, state history reset: {e}")

    ranges = load_ranges()
    advisories, cve_index, missing = ranges["advisories"], ranges["cve_index"], ranges["missing"]
    rate_limited = False
    fetched = 0

    alerts: dict[str, dict] = {}
    watched = unchecked = files_written = 0
    triage_files = sorted(p for p in TRIAGE_DIR.glob("*.md") if p.name not in ("README.md", "RECENT.md"))

    for path in triage_files:
        try:
            t = parse_triage(path)
        except Exception as e:
            errors.append(f"could not parse triage file {path.name}: {e}")
            continue
        if not t["ghsa"] and not t["cve"]:
            if t["was_exposed"]:
                errors.append(f"{path.name}: marked exposed but names no GHSA/CVE id — cannot reconcile")
            continue

        ghsa = t["ghsa"] or cve_index.get(t["cve"])
        key = ghsa or t["cve"]
        was = prev.get(key, {})
        tracked_before = t["was_exposed"] or was.get("state") in ("live", "accepted", "unverified")

        adv = advisories.get(ghsa) if ghsa else None
        stale = (adv is not None and was.get("state") in ("live", "accepted", "unverified")
                 and (date.today() - date.fromisoformat(adv["fetched"])).days >= RANGE_REFRESH_DAYS)
        fetch_error = None
        if (adv is None or stale) and key not in missing and fetch and not rate_limited:
            try:
                got = fetch_advisory(ghsa, None if ghsa else t["cve"], token)
                fetched += 1
                if got is None:
                    missing[key] = today
                else:
                    adv = got
                    advisories[got["ghsa"]] = got
                    if not ghsa:
                        cve_index[t["cve"]] = got["ghsa"]
                    ghsa = key = got["ghsa"]
                    was = prev.get(key, was)
            except RateLimited as e:
                rate_limited = True
                fetch_error = str(e)
                errors.append(f"{e} — remaining advisories not fetched this run")
            except Exception as e:
                fetch_error = f"advisory fetch failed: {e}"
                errors.append(f"{key}: {fetch_error}")

        if adv is None:
            if tracked_before:
                why = ("advisory not found in the GitHub Advisory Database" if key in missing
                       else fetch_error or "advisory ranges not fetched yet")
                alerts[key] = _entry(key, t, "UNKNOWN", "unverified", was, today, [], [],
                                     f"cannot check: {why}")
            else:
                unchecked += 1
            continue

        res = evaluate(adv, t, locations)
        if adv["withdrawn"]:
            state, evidence = "cleared", "advisory withdrawn by GitHub"
        elif res["live"]:
            state = "accepted" if t["accepted"] else "live"
            evidence = _fmt_versions(res["live"])
        elif res["unknown"]:
            state = "unverified"
            evidence = "cannot compare: " + "; ".join(
                sorted({f"{h['pkg']} in {h['label']} ({h['why']})" for h in res["unknown"]}))
        elif res["safe"]:
            state, evidence = "cleared", "now " + _fmt_versions(res["safe"])
        else:
            state, evidence = "cleared", "package no longer in any lockfile"

        if state == "cleared" and not tracked_before:
            watched += 1          # never exposed, still not exposed: nothing to record
            continue
        entry = _entry(key, t, adv["severity"], state, was, today, res["live"], res["unknown"], evidence)
        entry["regressed"] = state in ("live", "accepted") and not t["was_exposed"]
        alerts[key] = entry

    # ── Write back ────────────────────────────────────────────────────────────
    if not dry_run:
        for key, a in alerts.items():
            was = prev.get(key, {})
            if was.get("state") == a["state"] and was.get("current") == a["current"]:
                continue
            note = None
            if a["state"] == "cleared":
                note = (f"Cleared automatically {a['since']} by reconcile.py: {a['evidence']}. "
                        f"No manual action recorded.")
            try:
                if write_current(TRIAGE_DIR / a["file"], a["current"], note):
                    files_written += 1
            except Exception as e:
                errors.append(f"could not update {a['file']}: {e}")

    by_state = lambda s: [a for a in alerts.values() if a["state"] == s]
    live = by_state("live")
    ledger = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "projects": [n for n, _ in projects],
        "locations_scanned": len(locations),
        "counts": {
            "live_act": sum(1 for a in live if a["priority"] == "act"),
            "live_low": sum(1 for a in live if a["priority"] == "low"),
            "accepted": len(by_state("accepted")),
            "unverified": len(by_state("unverified")),
            "cleared": len(by_state("cleared")),
            "watched": watched,
            "unchecked": unchecked,
            "triage_files": len(triage_files),
            "advisories_fetched": fetched,
            "triage_files_updated": files_written,
        },
        "coverage_gaps": coverage_gaps(locations),
        "errors": errors,
        "alerts": alerts,
    }
    if fetched:
        _atomic_write(RANGES_FILE, json.dumps(ranges, indent=1))   # a cache, safe in dry runs
    if not dry_run:
        _atomic_write(LEDGER_FILE, json.dumps(ledger, indent=1))
    return ledger


def _entry(key, t, severity, state, was, today, live_hits, unknown_hits, evidence) -> dict:
    since = was.get("since", today) if was.get("state") == state else today
    if state in ("live", "accepted") and not was and t["detected"]:
        since = t["detected"]          # first reconcile: live since it was detected
    prio = "act" if any(h["priority"] == "act" for h in live_hits) else "low"
    tags = sorted({tag for h in live_hits for tag in h["tags"]})
    icon = {"live": "⚠️ Live", "accepted": "🟡 Accepted (still in range)",
            "unverified": "❓ Unverified", "cleared": "✅ Cleared"}[state]
    current = f"{icon} since {since} — {evidence}"
    if state in ("live", "accepted"):
        fixes = sorted({h["fix"] for h in live_hits if h["fix"]})
        current += f" · fix: {', '.join(fixes) if fixes else 'none published'}"
        current += f" · priority: {prio}" + (f" ({', '.join(tags)})" if tags else "")
    current += " · reconcile.py"
    return {
        "id": key, "file": t["file"], "title": t["title"], "severity": severity,
        "state": state, "since": since, "detected": t["detected"],
        "priority": prio if state in ("live", "accepted") else None,
        "tags": tags, "evidence": evidence, "current": current,
        "hits": live_hits, "unknown": unknown_hits,
    }


# ── Reports ───────────────────────────────────────────────────────────────────
def _age(a: dict) -> str:
    try:
        d = (date.today() - date.fromisoformat(a["detected"] or a["since"])).days
        return f"{d}d"
    except Exception:
        return "?"


def _alert_lines(a: dict, repo: str | None = None) -> list[str]:
    hits = [h for h in a["hits"] if repo is None or h["project"] == repo]
    lines = [f"- [{a['severity']}] {a['id']} · {_age(a)} old · {a['title'][:90]}"]
    for h in hits:
        extra = [h["priority"]] + h["tags"]
        if h["cooldown_exempt"]:
            extra.append("cooldown-exempt")
        src = "; not pinned, version from local venv" if h.get("source") == "venv" else ""
        lines.append(f"    {h['pkg']} {h['version']} → fix {h['fix'] or 'none published'} "
                     f"in {h['label']} ({h['file']}{src}) · {', '.join(extra)}")
    return lines


def _sorted(alerts: list[dict]) -> list[dict]:
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["detected"] or a["since"]))


def render_report(ledger: dict, repo: str | None = None, cleared_since: str | None = None) -> str:
    """Plain-text live list. With repo, only that repo's hits."""
    alerts = list(ledger["alerts"].values())
    mine = lambda a: repo is None or any(h["project"] == repo for h in a["hits"] + a["unknown"])
    live = _sorted([a for a in alerts if a["state"] == "live" and mine(a)])
    if repo:   # per-repo priority comes from that repo's own hits
        act = [a for a in live if any(h["project"] == repo and h["priority"] == "act" for h in a["hits"])]
    else:
        act = [a for a in live if a["priority"] == "act"]
    low = [a for a in live if a not in act]
    accepted = _sorted([a for a in alerts if a["state"] == "accepted" and mine(a)])
    unverified = _sorted([a for a in alerts if a["state"] == "unverified" and mine(a)])
    c = ledger["counts"]

    out = [f"Advisory ledger{f' — {repo}' if repo else ''} (generated {ledger['generated_at']})",
           f"{len(act)} to act on · {len(low)} low priority · {len(accepted)} accepted · "
           f"{len(unverified)} unverified"
           + ("" if repo else f" · {c['cleared']} cleared · {c['watched']} watched (never exposed)"), ""]
    if ledger["errors"]:
        out += [f"!! LEDGER DEGRADED — {len(ledger['errors'])} error(s):"]
        out += [f"   {e}" for e in ledger["errors"][:10]]
        if len(ledger["errors"]) > 10:
            out += [f"   … and {len(ledger['errors']) - 10} more (see triage/ledger.json)"]
        out += [""]
    out += ["ACT — live and reachable as configured:"]
    out += [l for a in act for l in _alert_lines(a, repo)] or ["  none"]
    out += ["", "LOW — live, but tagged as unable to bite here:"]
    out += [l for a in low for l in _alert_lines(a, repo)] or ["  none"]
    if unverified:
        out += ["", "UNVERIFIED — was exposed, cannot be checked now (not safe, not confirmed):"]
        out += [f"- [{a['severity']}] {a['id']} · {a['title'][:80]}\n    {a['evidence']}" for a in unverified]
    if accepted:
        out += ["", "ACCEPTED — still in range, risk accepted in the triage file:"]
        out += [f"- [{a['severity']}] {a['id']} · {a['title'][:80]}" for a in accepted]
    if not repo:
        if cleared_since:
            newly = [a for a in alerts if a["state"] == "cleared" and a["since"] >= cleared_since]
            out += ["", f"CLEARED since {cleared_since}: {len(newly)}"]
            out += [f"- {a['id']} · {a['title'][:70]} — {a['evidence'][:90]}" for a in _sorted(newly)[:25]]
        regressed = [a for a in alerts if a.get("regressed")]
        if regressed:
            out += ["", "REGRESSED — not exposed when first triaged, exposed now:"]
            out += [f"- {a['id']} · {a['title'][:80]}" for a in regressed]
        out += ["", f"COVERAGE GAPS ({len(ledger['coverage_gaps'])}):"]
        out += [f"- {g}" for g in ledger["coverage_gaps"]] or ["  none"]
        if c["unchecked"]:
            out += ["", f"{c['unchecked']} never-exposed advisories could not be range-checked "
                        f"(not in GitHub's advisory database, or not fetched yet)."]
    return "\n".join(out)


# ── CLI ───────────────────────────────────────────────────────────────────────
def _cli_exempt(ledger: dict, repo: str, pkg: str, target: str) -> str:
    """One line the housekeeping agent relays verbatim."""
    want = pkg.lower()
    hits = [(a, h) for a in ledger["alerts"].values() if a["state"] == "live"
            for h in a["hits"] if h["project"] == repo and h["pkg"] in (want, _norm_pypi(want))]
    if not hits:
        return f"NOT EXEMPT: no live advisory for {pkg} in {repo} — normal 14-day soak applies"
    try:
        tv = Version(target)
    except InvalidVersion:
        return f"NOT EXEMPT: cannot parse target version '{target}'"
    for a, h in hits:
        try:
            same = h["fix"] and Version(h["fix"]) == tv
        except InvalidVersion:
            same = False
        if same and h["cooldown_exempt"]:
            return (f"EXEMPT: {pkg} {target} is the named fix for {a['id']} [{a['severity']}], "
                    f"live in {h['label']} — skip the 14-day soak for this exact version only")
    fixes = sorted({h["fix"] or "none" for _, h in hits})
    reasons = sorted({f"{a['id']} [{a['severity']}] priority {h['priority']}"
                      + (f" ({', '.join(h['tags'])})" if h["tags"] else "") for a, h in hits})
    return (f"NOT EXEMPT: {target} is not an exempt fix version for {pkg} in {repo} "
            f"(named fix: {', '.join(fixes)}; {'; '.join(reasons)}). Exemption needs a HIGH/CRITICAL "
            f"advisory with priority act, and TARGET equal to its named fix. Normal 14-day soak applies")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]

    def opt(name: str) -> str | None:
        if name in args:
            i = args.index(name)
            if i + 1 >= len(args):
                raise SystemExit(f"LEDGER ERROR: {name} needs a value")
            val = args[i + 1]
            del args[i:i + 2]
            return val
        return None

    if cmd in ("note", "mark"):
        if cmd == "note":
            if len(args) != 2:
                raise SystemExit("usage: reconcile.py note ID TEXT")
            path, line = find_triage_file(args[0]), f"{date.today().isoformat()} — {args[1]}"
        else:
            reach, accept = opt("--not-reachable"), opt("--accept")
            if len(args) != 1 or bool(reach) == bool(accept):
                raise SystemExit("usage: reconcile.py mark ID (--not-reachable TEXT | --accept TEXT)")
            path = find_triage_file(args[0])
            line = (f"Not reachable: {reach} ({date.today().isoformat()})" if reach
                    else f"Accepted: {accept} ({date.today().isoformat()})")
        append_resolution(path, line)
        print(f"recorded in triage/{path.name}: {line}")
        return 0

    repo = opt("--repo")
    dry = "--dry-run" in args
    try:
        ledger = run(dry_run=dry, fetch="--no-fetch" not in args)
    except Exception as e:
        print(f"LEDGER ERROR: reconcile could not run — {type(e).__name__}: {e}")
        return 2

    if cmd == "exempt":
        positional = [a for a in args if not a.startswith("--")]
        if not repo or len(positional) != 2:
            print("LEDGER ERROR: usage: reconcile.py exempt --repo NAME PACKAGE TARGET")
            return 2
        print(_cli_exempt(ledger, repo, positional[0], positional[1]))
    elif cmd == "live":
        if not repo:
            print("LEDGER ERROR: usage: reconcile.py live --repo NAME")
            return 2
        if repo not in ledger["projects"]:
            print(f"LEDGER ERROR: '{repo}' is not in the shared project list — its lockfiles "
                  f"were not scanned ({', '.join(ledger['projects'])})")
            return 2
        print(render_report(ledger, repo=repo))
    elif cmd in ("run", "report"):
        print(render_report(ledger, repo=repo))
        if dry:
            print("\n(dry run — ledger and triage files not written)")
        else:
            print(f"\n{ledger['counts']['triage_files_updated']} triage file(s) updated; "
                  f"{ledger['counts']['advisories_fetched']} advisory range(s) fetched.")
    else:
        print(f"LEDGER ERROR: unknown command '{cmd}'")
        return 2
    return 1 if ledger["errors"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
