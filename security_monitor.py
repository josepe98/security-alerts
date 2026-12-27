#!/Users/erikjosephson/.venv/bin/python
"""
Security Alert Monitor v1
Sources : CISA Alerts RSS, GitHub Advisory Database, OSV, GitHub Security Blog, Bleeping Computer, Krebs on Security
Routing : immediate email only for a new CRITICAL/HIGH exposure (or one whose
          version could not be checked) and for CRITICAL incident news.
          Everything else goes into one daily digest whose body is the live
          list from the advisory ledger (reconcile.py): what is still exposed
          right now, with its age, not every advisory that was ever published.
Delivery: Fastmail SMTP
Schedule: Every 60 minutes via launchd

Usage:
  python security_monitor.py                   # normal run
  python security_monitor.py --test            # send a test email and exit
  python security_monitor.py --digest-preview  # print today's digest, send nothing
"""

import json
import logging
import os
import re
import smtplib
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import httpx
import yaml
from anthropic import Anthropic
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

import reconcile  # deterministic advisory ledger + shared project list (no secrets needed)

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
STATE_FILE = BASE_DIR / "state.json"
STACK_FILE = BASE_DIR / "stack.yaml"
LOG_FILE   = BASE_DIR / "security_monitor.log"
TRIAGE_DIR  = BASE_DIR / "triage"
RECENT_JSON = TRIAGE_DIR / "recent.json"
RECENT_MD   = TRIAGE_DIR / "RECENT.md"
MAX_RECENT  = 10

# Maps our internal ecosystem keys → OSV ecosystem names (case-sensitive in OSV API)
INTERNAL_TO_OSV_ECO: dict[str, str] = {
    "npm":      "npm",
    "pypi":     "PyPI",
    "go":       "Go",
    "rubygems": "RubyGems",
    "composer": "Packagist",
}

# ── Logging ───────────────────────────────────────────────────────────────────
# Only add a stream handler when running interactively — launchd pipes stdout
# to the same log file as FileHandler, which would duplicate every line.
_log_handlers: list[logging.Handler] = [logging.FileHandler(LOG_FILE)]
if sys.stdout.isatty():
    _log_handlers.append(logging.StreamHandler(sys.stdout))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=_log_handlers,
)
log = logging.getLogger(__name__)

# ── Ecosystem helpers ─────────────────────────────────────────────────────────
def _normalize_eco(eco_raw: str) -> str:
    """Normalize ecosystem names from any source to our internal keys."""
    return {
        "npm":       "npm",
        "pip":       "pypi",
        "pypi":      "pypi",
        "go":        "go",
        "golang":    "go",
        "rubygems":  "rubygems",
        "ruby":      "rubygems",
        "packagist": "composer",
        "composer":  "composer",
        "php":       "composer",
    }.get(eco_raw.lower().strip(), eco_raw.lower().strip())


_MCP_CONFIG_FILENAMES: frozenset[str] = frozenset({
    "mcp.json", "claude_desktop_config.json", "mcp_config.json",
    "mcp_settings.json", "cline_mcp_settings.json", ".mcp.json",
})

# Path fragments that mark plugin marketplace caches and bundled template
# configs rather than servers the user actually connected. Without these,
# every server named in a never-installed plugin manifest (servicenow,
# zoominfo, benchling, ...) gets reported as part of the stack (see
# triage/bc_..._servicenow.md for the false positive this caused).
_MCP_IGNORED_PATH_PARTS: frozenset[str] = frozenset({
    "cowork_plugins", "local-agent-mode-sessions", "marketplaces",
    "cache", "configs", "node_modules",
})

# App folders under ~/Library/Application Support that can hold MCP configs.
# Listed explicitly rather than walking all of Application Support: recursing
# into other apps' data trips macOS's "access data from other apps" block,
# and the blocked folders were silently skipped. Add new MCP clients here.
_MCP_APP_SUPPORT_DIRS: tuple[str, ...] = (
    "Claude", "Claude-3p", "fastmcp", "Zed",
    "Code/User", "Code - Insiders/User", "Cursor/User", "Windsurf/User",
)


def scan_mcp_configs() -> list[str]:
    """Scan known MCP config file locations and return a sorted list of server IDs.

    Looks in ~/.config, ~/.claude, and the known MCP client folders under
    ~/Library/Application Support (_MCP_APP_SUPPORT_DIRS) for any of the
    well-known MCP config filenames. Ported from Perplexity's bumblebee
    (internal/ecosystem/mcp/mcp.go). Skips plugin marketplace caches and
    template configs, which describe installable servers, not configured ones.
    """
    server_ids: set[str] = set()
    app_support = Path.home() / "Library" / "Application Support"
    search_roots = [
        Path.home() / ".config",
        Path.home() / ".claude",
        *(app_support / d for d in _MCP_APP_SUPPORT_DIRS),
    ]
    for root in search_roots:
        if not root.exists():
            continue
        # rglob silently skips directories it can't read, so probe first.
        try:
            os.listdir(root)
        except OSError as e:
            log.warning(f"MCP scan: cannot read {root} ({e}); its servers will be missing")
            continue
        for config_name in _MCP_CONFIG_FILENAMES:
            for config_file in root.rglob(config_name):
                if _MCP_IGNORED_PATH_PARTS.intersection(config_file.parts):
                    continue
                try:
                    data = json.loads(config_file.read_text())
                    servers = data.get("mcpServers", data.get("servers", {}))
                    if isinstance(servers, dict):
                        server_ids.update(servers.keys())
                except Exception as e:
                    log.warning(f"MCP scan: could not parse {config_file}: {e}")
    return sorted(server_ids)


# ── Config from environment ───────────────────────────────────────────────────
def require_env(key: str) -> str:
    val = os.environ.get(key)
    if not val:
        log.error(f"Missing required environment variable: {key}")
        sys.exit(1)
    return val

FASTMAIL_USER         = require_env("FASTMAIL_USER")
FASTMAIL_APP_PASSWORD = require_env("FASTMAIL_APP_PASSWORD")
ANTHROPIC_API_KEY     = require_env("ANTHROPIC_API_KEY")
GITHUB_TOKEN          = os.environ.get("GITHUB_TOKEN")  # Optional but recommended

anthropic = Anthropic(api_key=ANTHROPIC_API_KEY)

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
# Other vocabularies for the same levels (GitHub and OSV say MODERATE).
_SEVERITY_ALIASES = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "SEVERE": "HIGH"}


def _normalize_severity(raw: str | None) -> str:
    """Map a source's severity word onto SEVERITY_RANK. A word we do not know
    becomes UNKNOWN, which is still scored, instead of ranking as 0 and being
    dropped without a trace."""
    sev = (raw or "").strip().upper()
    sev = _SEVERITY_ALIASES.get(sev, sev)
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


# ── Fetch health ──────────────────────────────────────────────────────────────
# Each fetcher logs and swallows its own error so one dead feed cannot stop the
# run. That must not make a blind run look like a quiet one: every fetcher also
# records its name here, and main() holds the cursor / raises the alarm from it.
FETCH_SOURCES   = ("CISA", "GitHub Blog", "Bleeping Computer", "Krebs", "GitHub Advisory", "OSV")
_FETCH_FAILURES: set[str] = set()


# ── State management ──────────────────────────────────────────────────────────
def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {"seen_ids": [], "last_run": None}


def save_state(state: dict, cursor: datetime | None = None):
    """Persist state. `cursor` moves the GitHub Advisory "published since"
    cursor; pass None to HOLD it (the advisory fetch failed, so the window it
    covered has not been seen and must be asked for again next run)."""
    state["seen_ids"] = list(set(state["seen_ids"]))[-20_000:]
    if cursor is not None:
        state["last_run"] = cursor.isoformat()
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ── Stack context (for Claude relevance scoring) ──────────────────────────────
def build_stack_context(installed: dict | None = None) -> str:
    """Combine stack.yaml (platforms/runtimes) with live package scans.

    Args:
        installed: Output of build_installed_versions() — used to seed npm/pypi
                   package lists and add go/rubygems/composer sections so Haiku's
                   relevance scorer sees the full stack.
    """
    stack = yaml.safe_load(STACK_FILE.read_text())

    npm_packages:    set[str] = set(installed.get("npm",  {}).keys()) if installed else set()
    python_packages: set[str] = set(installed.get("pypi", {}).keys()) if installed else set()

    for raw_path in reconcile.project_paths(STACK_FILE):
        project = Path(raw_path).expanduser()
        if not project.exists():
            log.warning(f"Project path not found, skipping: {project}")
            continue

        for pkg_file in project.rglob("package.json"):
            if "node_modules" in pkg_file.parts or ".claude" in pkg_file.parts:
                continue
            try:
                data = json.loads(pkg_file.read_text())
                for section in ("dependencies", "devDependencies"):
                    npm_packages.update(data.get(section, {}).keys())
            except Exception as e:
                log.warning(f"Failed to parse {pkg_file}: {e}")

        for req_file in project.rglob("requirements.txt"):
            if ".claude" in req_file.parts:
                continue
            try:
                for line in req_file.read_text().splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    pkg = line.split("==")[0].split(">=")[0].split("<=")[0] \
                               .split("~=")[0].split("[")[0].split(";")[0].strip()
                    if pkg:
                        python_packages.add(pkg.lower())
            except Exception as e:
                log.warning(f"Failed to parse {req_file}: {e}")

        for pyproject in project.rglob("pyproject.toml"):
            if ".claude" in pyproject.parts:
                continue
            try:
                data = tomllib.loads(pyproject.read_bytes().decode())
                deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
                python_packages.update(k.lower() for k in deps if k.lower() != "python")
            except Exception as e:
                log.warning(f"Failed to parse {pyproject}: {e}")

    platforms = stack.get("platforms", [])
    runtimes  = stack.get("runtimes", [])

    lines = ["## Erik's Technology Stack\n"]
    lines.append("### Platforms & Cloud Services")
    for p in platforms:
        lines.append(f"- {p['name']} ({p.get('type', '')})")
    lines.append("\n### Runtimes")
    for r in runtimes:
        lines.append(f"- {r['name']} {r.get('version', '')}")
    lines.append(f"\n### npm Packages ({len(npm_packages)} packages)")
    lines.append(", ".join(sorted(npm_packages)))
    lines.append(f"\n### Python Packages ({len(python_packages)} packages)")
    lines.append(", ".join(sorted(python_packages)))

    # Additional ecosystems from bumblebee inventory
    if installed:
        for eco_key, eco_label in [
            ("go",       "Go Modules"),
            ("rubygems", "Ruby Gems"),
            ("composer", "Composer Packages"),
        ]:
            pkgs = sorted(installed.get(eco_key, {}).keys())
            if pkgs:
                lines.append(f"\n### {eco_label} ({len(pkgs)} packages)")
                lines.append(", ".join(pkgs))

    # MCP server IDs from Claude Desktop / Cursor / other MCP host configs
    mcp_servers = scan_mcp_configs()
    if mcp_servers:
        lines.append(f"\n### MCP Servers ({len(mcp_servers)} configured)")
        lines.extend(f"- {s}" for s in mcp_servers)

    return "\n".join(lines)


# ── Installed versions (for exposure checking) ────────────────────────────────
# Regex for Gemfile.lock spec lines — exactly 4-space indent, e.g. "    rails (7.1.0)"
_GEMFILE_SPEC_RE = re.compile(r'^    ([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)')


def _install_location(project: Path, project_name: str, dep_file: Path) -> tuple[str, str]:
    """
    Resolve the directory that owns a dependency file to (label, abs_path).

    label is the project name plus the sub-path when the file lives in a nested
    sub-project (e.g. "canopy/frontend" for canopy/frontend/package-lock.json).
    abs_path is the install directory remediation commands must target — a
    `npm install` at the project root would patch the wrong tree.
    """
    install_dir = dep_file.parent
    rel = install_dir.relative_to(project)
    label = project_name if rel == Path(".") else f"{project_name}/{rel.as_posix()}"
    return label, str(install_dir)


def build_installed_versions() -> dict[str, dict[str, list[tuple[str, str, str]]]]:
    """
    Scan lock files across all project_paths for every supported ecosystem.
    Each entry is (version, location_label, install_dir) where install_dir is
    the directory owning the lock file — not necessarily the project root.
    Returns: {"npm": {"axios": [("1.4.0", "canopy/frontend", "/Users/erik/canopy/frontend"), ...]},
              "pypi": ..., "go": ..., "rubygems": ..., "composer": ...}

    Ecosystem scanners ported from Perplexity's bumblebee open-source scanner:
      npm/pypi  — original logic
      go        — go.sum line parsing (bumblebee: internal/ecosystem/gomod/gomod.go)
      rubygems  — Gemfile.lock spec-block parsing (bumblebee: internal/ecosystem/rubygems)
      composer  — composer.lock JSON parsing (bumblebee: internal/ecosystem/composer)
    """
    result: dict[str, dict[str, list[tuple[str, str, str]]]] = {
        "npm": {}, "pypi": {}, "go": {}, "rubygems": {}, "composer": {},
    }
    for raw_path in reconcile.project_paths(STACK_FILE):
        project = Path(raw_path).expanduser()
        if not project.exists():
            continue
        project_name = project.name

        # ── npm: package-lock.json ─────────────────────────────────────────────
        for lock_file in project.rglob("package-lock.json"):
            if ".claude" in lock_file.parts or "node_modules" in lock_file.parts:
                continue
            label, install_dir = _install_location(project, project_name, lock_file)
            try:
                data = json.loads(lock_file.read_text())
                lock_ver = data.get("lockfileVersion", 1)

                if lock_ver >= 2:
                    # v2/v3: packages dict keyed by "node_modules/<name>"
                    for key, val in data.get("packages", {}).items():
                        if not key.startswith("node_modules/"):
                            continue
                        # Strip "node_modules/" prefix; handle scoped packages
                        pkg_name = key.removeprefix("node_modules/").lower()
                        version  = val.get("version", "")
                        if pkg_name and version:
                            result["npm"].setdefault(pkg_name, []).append((version, label, install_dir))
                else:
                    # v1: flat dependencies dict (may be nested)
                    def _collect_v1(deps: dict) -> None:
                        for pkg, info in deps.items():
                            version = info.get("version", "")
                            if version:
                                result["npm"].setdefault(pkg.lower(), []).append((version, label, install_dir))
                            if "dependencies" in info:
                                _collect_v1(info["dependencies"])
                    _collect_v1(data.get("dependencies", {}))
            except Exception as e:
                log.warning(f"Failed to parse {lock_file}: {e}")

        # ── Python: requirements.txt (pinned lines only) ───────────────────────
        for req_file in project.rglob("requirements.txt"):
            if ".claude" in req_file.parts:
                continue
            label, install_dir = _install_location(project, project_name, req_file)
            try:
                for line in req_file.read_text().splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "==" not in line:
                        continue
                    parts = line.split("==", 1)
                    pkg_name = parts[0].split("[")[0].strip().lower()
                    version  = parts[1].split(";")[0].strip()
                    if pkg_name and version:
                        result["pypi"].setdefault(pkg_name, []).append((version, label, install_dir))
            except Exception as e:
                log.warning(f"Failed to parse {req_file}: {e}")

        # ── Python: poetry.lock ────────────────────────────────────────────────
        for poetry_lock in project.rglob("poetry.lock"):
            if ".claude" in poetry_lock.parts:
                continue
            label, install_dir = _install_location(project, project_name, poetry_lock)
            try:
                content = poetry_lock.read_text()
                for block in re.split(r'\[\[package\]\]', content)[1:]:
                    name_m = re.search(r'name\s*=\s*"([^"]+)"', block)
                    ver_m  = re.search(r'version\s*=\s*"([^"]+)"', block)
                    if name_m and ver_m:
                        pkg_name = name_m.group(1).lower()
                        version  = ver_m.group(1)
                        result["pypi"].setdefault(pkg_name, []).append((version, label, install_dir))
            except Exception as e:
                log.warning(f"Failed to parse {poetry_lock}: {e}")

        # ── Go: go.sum ────────────────────────────────────────────────────────────
        # Each line: "<module> <version> <hash>"  (two entries per module: source + go.mod)
        # Ported from bumblebee internal/ecosystem/gomod/gomod.go
        for go_sum in project.rglob("go.sum"):
            if ".claude" in go_sum.parts:
                continue
            label, install_dir = _install_location(project, project_name, go_sum)
            try:
                for line in go_sum.read_text().splitlines():
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    module  = parts[0]
                    version = parts[1]
                    # Skip the "module v1.2.3/go.mod" pseudo-entries
                    if "/go.mod" in version:
                        continue
                    result["go"].setdefault(module, []).append((version, label, install_dir))
            except Exception as e:
                log.warning(f"Failed to parse {go_sum}: {e}")

        # ── Ruby: Gemfile.lock ─────────────────────────────────────────────────
        # Ported from bumblebee internal/ecosystem/rubygems/rubygems.go
        for gemfile_lock in project.rglob("Gemfile.lock"):
            if ".claude" in gemfile_lock.parts:
                continue
            label, install_dir = _install_location(project, project_name, gemfile_lock)
            try:
                in_specs = False
                for line in gemfile_lock.read_text().splitlines():
                    if line.strip() == "specs:":
                        in_specs = True
                        continue
                    if in_specs:
                        if line and not line.startswith(" "):
                            in_specs = False
                            continue
                        m = _GEMFILE_SPEC_RE.match(line)
                        if m:
                            result["rubygems"].setdefault(m.group(1).lower(), []).append(
                                (m.group(2), label, install_dir))
            except Exception as e:
                log.warning(f"Failed to parse {gemfile_lock}: {e}")

        # ── Composer: composer.lock ────────────────────────────────────────────
        # Ported from bumblebee internal/ecosystem/composer/composer.go
        for composer_lock in project.rglob("composer.lock"):
            if ".claude" in composer_lock.parts:
                continue
            label, install_dir = _install_location(project, project_name, composer_lock)
            try:
                data = json.loads(composer_lock.read_text())
                for section in ("packages", "packages-dev"):
                    for pkg in data.get(section, []):
                        name    = pkg.get("name", "").lower()
                        version = pkg.get("version", "")
                        if name and version:
                            result["composer"].setdefault(name, []).append((version, label, install_dir))
            except Exception as e:
                log.warning(f"Failed to parse {composer_lock}: {e}")

    counts = ", ".join(f"{k}={len(v)}" for k, v in sorted(result.items()) if v)
    log.info(f"Installed versions scanned: {counts or 'nothing found'}")
    return result


# ── Advisory model ────────────────────────────────────────────────────────────
class Advisory:
    def __init__(self, id: str, source: str, title: str, description: str,
                 severity: str, url: str, published: str,
                 packages: list[str] | None = None,
                 affected_ranges: list[dict] | None = None):
        self.id              = id
        self.source          = source
        self.title           = title
        self.description     = description
        self.severity        = _normalize_severity(severity)
        self.url             = url
        self.published       = published
        self.packages        = packages or []
        # Each entry: {"ecosystem": "npm"|"pypi", "name": str, "specifier": str, "fixed": str|None}
        # specifier is a packaging.SpecifierSet-compatible string e.g. ">= 0.0.0, < 1.7.4"
        self.affected_ranges = affected_ranges or []


# ── Exposure checking ─────────────────────────────────────────────────────────
def check_exposure(advisory: Advisory,
                   installed: dict[str, dict[str, list[tuple[str, str, str]]]]
                   ) -> list[dict]:
    """
    Compare this advisory's affected_ranges against installed package versions.
    Returns list of hits: {"pkg", "version", "project", "path", "fix", "exposed"}
    project is the location label (e.g. "canopy/frontend"); path is the absolute
    install directory owning the lock file.
    exposed = True | False | None (None = version parse failed)
    """
    # One hit per pkg+version+install dir, judged against EVERY range the
    # advisory lists for that package. Advisories commonly carry one range per
    # release line ("< 0.36.0" and ">= 1.0.0, < 1.22.0"); a version is exposed
    # if it falls in any of them. (Until 2026-12-27 only the first range was
    # tested and the rest were skipped as "duplicates", so a 1.x install was
    # reported not affected whenever the 0.x range came first.)
    by_key: dict[tuple, dict] = {}

    for ar in advisory.affected_ranges:
        eco      = ar["ecosystem"]
        name     = ar["name"]
        specifier = ar["specifier"]
        fix      = ar.get("fixed")

        # Go module versions use "v"-prefixed semver (e.g. v1.2.3).
        # Strip the prefix from specifiers so packaging.SpecifierSet can parse them.
        if eco == "go":
            specifier = re.sub(r'\bv(\d+\.\d+)', r'\1', specifier)

        # GitHub's vulnerable_version_range uses a bare "=" for exact matches
        # (e.g. "= 3.4.4"), which is NOT valid PEP 440 — packaging needs "==".
        # Normalize any token-initial single "=" to "==" so SpecifierSet parses
        # it instead of raising InvalidSpecifier (which silently voids the check).
        specifier = re.sub(r'(?<![<>=!])=(?!=)', '==', specifier)

        installed_entries = installed.get(eco, {}).get(name, [])
        if not installed_entries:
            continue  # package not installed in any project

        try:
            spec_set = SpecifierSet(specifier, prereleases=True)
        except InvalidSpecifier:
            spec_set = None

        for version_str, project, path in installed_entries:
            # Strip Go "v" prefix from installed version strings before comparison
            if eco == "go" and version_str.startswith("v"):
                version_str = version_str[1:]
            exposed: bool | None = None
            if spec_set is not None:
                try:
                    exposed = Version(version_str) in spec_set
                except InvalidVersion:
                    pass

            key  = (name, version_str, path)
            prev = by_key.get(key)
            # True beats None (could not compare) beats False; the first range
            # that reaches a level keeps its own fix version.
            rank = {True: 2, None: 1, False: 0}
            if prev is None or rank[exposed] > rank[prev["exposed"]]:
                by_key[key] = {"pkg": name, "version": version_str,
                               "project": project, "path": path,
                               "fix": fix, "exposed": exposed}

    return list(by_key.values())


# ── Fetchers ──────────────────────────────────────────────────────────────────
def _osv_events_to_specifier(events: list[dict]) -> tuple[str, str | None]:
    """
    Convert OSV SEMVER events list to a SpecifierSet-compatible string.
    Returns (specifier_str, fixed_version_or_None).
    """
    introduced = None
    fixed      = None
    for ev in events:
        if "introduced" in ev:
            introduced = ev["introduced"]
        if "fixed" in ev:
            fixed = ev["fixed"]

    parts = []
    if introduced and introduced not in ("0", "0.0.0"):
        parts.append(f">= {introduced}")
    else:
        parts.append(">= 0.0.0")
    if fixed:
        parts.append(f"< {fixed}")

    return ", ".join(parts), fixed


def fetch_cisa() -> list[Advisory]:
    advisories = []
    try:
        resp = httpx.get(
            "https://www.cisa.gov/cybersecurity-advisories/all.xml",
            timeout=30, follow_redirects=True,
        )
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        for item in root.findall(".//item"):
            title       = item.findtext("title", "").strip()
            link        = item.findtext("link", "").strip()
            description = item.findtext("description", "").strip()
            pub_date    = item.findtext("pubDate", "").strip()
            guid        = item.findtext("guid", link).strip()

            # CISA advisories are platform/product advisories — no structured
            # version data in the RSS feed, so affected_ranges stays empty.
            advisories.append(Advisory(
                id          = f"cisa:{guid}",
                source      = "CISA",
                title       = title,
                description = description[:2000],
                severity    = "UNKNOWN",
                url         = link,
                published   = pub_date,
            ))
    except Exception as e:
        log.error(f"CISA fetch failed: {e}")
        _FETCH_FAILURES.add("CISA")

    log.info(f"CISA: {len(advisories)} advisories fetched")
    return advisories


def fetch_github_blog() -> list[Advisory]:
    advisories = []
    try:
        resp = httpx.get(
            "https://github.blog/tag/security/feed/",
            timeout=30, follow_redirects=True,
        )
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        for item in root.findall(".//item"):
            title       = item.findtext("title", "").strip()
            link        = item.findtext("link", "").strip()
            description = item.findtext("description", "").strip()
            pub_date    = item.findtext("pubDate", "").strip()
            guid        = item.findtext("guid", link).strip()

            advisories.append(Advisory(
                id          = f"ghblog:{guid}",
                source      = "GitHub Blog",
                title       = title,
                description = description[:2000],
                severity    = "UNKNOWN",
                url         = link,
                published   = pub_date,
            ))
    except Exception as e:
        log.error(f"GitHub Blog fetch failed: {e}")
        _FETCH_FAILURES.add("GitHub Blog")

    log.info(f"GitHub Blog: {len(advisories)} posts fetched")
    return advisories


def fetch_bleeping_computer() -> list[Advisory]:
    advisories = []
    try:
        resp = httpx.get(
            "https://www.bleepingcomputer.com/feed/",
            timeout=30, follow_redirects=True,
        )
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        for item in root.findall(".//item"):
            title       = item.findtext("title", "").strip()
            link        = item.findtext("link", "").strip()
            description = item.findtext("description", "").strip()
            pub_date    = item.findtext("pubDate", "").strip()
            guid        = item.findtext("guid", link).strip()

            advisories.append(Advisory(
                id          = f"bc:{guid}",
                source      = "Bleeping Computer",
                title       = title,
                description = description[:2000],
                severity    = "UNKNOWN",
                url         = link,
                published   = pub_date,
            ))
    except Exception as e:
        log.error(f"Bleeping Computer fetch failed: {e}")
        _FETCH_FAILURES.add("Bleeping Computer")

    log.info(f"Bleeping Computer: {len(advisories)} posts fetched")
    return advisories


def fetch_krebs() -> list[Advisory]:
    advisories = []
    try:
        resp = httpx.get(
            "https://krebsonsecurity.com/feed/",
            timeout=30, follow_redirects=True,
        )
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        for item in root.findall(".//item"):
            title       = item.findtext("title", "").strip()
            link        = item.findtext("link", "").strip()
            description = item.findtext("description", "").strip()
            pub_date    = item.findtext("pubDate", "").strip()
            guid        = item.findtext("guid", link).strip()

            advisories.append(Advisory(
                id          = f"krebs:{guid}",
                source      = "Krebs on Security",
                title       = title,
                description = description[:2000],
                severity    = "UNKNOWN",
                url         = link,
                published   = pub_date,
            ))
    except Exception as e:
        log.error(f"Krebs fetch failed: {e}")
        _FETCH_FAILURES.add("Krebs")

    log.info(f"Krebs on Security: {len(advisories)} posts fetched")
    return advisories


GH_ADVISORY_MAX_PAGES = 30   # 100 per page


def _gh_time(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def fetch_github_advisories(since: datetime | None) -> list[Advisory]:
    """Reviewed advisories that are NEW since `since`: published, or reviewed
    by GitHub, after it.

    An advisory keeps its original publish date when GitHub reviews it later —
    often days or weeks later, and it only shows in the reviewed list from then.
    Asking for `published > since` therefore never returns it (in a ten-day
    sample that was more than half of all newly reviewed advisories). So ask
    for everything `modified` since, read every page, and keep what was
    published or reviewed in the window; plain edits of old advisories are
    dropped.
    """
    advisories = []
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    params: dict | None = {"per_page": 100, "sort": "updated", "direction": "desc", "type": "reviewed"}
    if since:
        params["modified"] = f">{since.strftime('%Y-%m-%dT%H:%M:%SZ')}"

    try:
        items: list[dict] = []
        url: str | None = "https://api.github.com/advisories"
        for _ in range(GH_ADVISORY_MAX_PAGES):
            resp = httpx.get(url, headers=headers, params=params, timeout=30)
            resp.raise_for_status()
            items.extend(resp.json())
            url    = resp.links.get("next", {}).get("url")
            params = None          # the next-page URL already carries the query
            if not url:
                break
        if url:
            # More pages than the cap: what was read is still used, but the
            # window is incomplete, so the cursor must not move past it.
            log.error(f"GitHub Advisory: more than {GH_ADVISORY_MAX_PAGES} pages modified since "
                      f"the cursor; the rest were not read")
            _FETCH_FAILURES.add("GitHub Advisory")

        edits = 0
        for item in items:
            if since:
                newest = max((t for t in (_gh_time(item.get("published_at")),
                                          _gh_time(item.get("github_reviewed_at"))) if t),
                             default=None)
                if newest is not None and newest <= since:
                    edits += 1     # an edit to an advisory that was already out
                    continue
            packages        = []
            affected_ranges = []

            for vuln in item.get("vulnerabilities", []):
                pkg = vuln.get("package", {})
                if not pkg.get("name"):
                    continue

                eco      = _normalize_eco(pkg.get("ecosystem", ""))
                pkg_name = pkg["name"].lower()
                packages.append(f"{pkg.get('ecosystem', '?')}/{pkg['name']}")

                # Capture version range for exposure checking (all tracked ecosystems)
                version_range = vuln.get("vulnerable_version_range", "")
                fixed_ver     = vuln.get("first_patched_version")
                if version_range and eco in INTERNAL_TO_OSV_ECO:
                    affected_ranges.append({
                        "ecosystem": eco,
                        "name":      pkg_name,
                        "specifier": version_range,  # close to packaging notation; check_exposure normalizes bare "=" → "=="
                        "fixed":     fixed_ver,
                    })

            advisories.append(Advisory(
                id              = f"ghsa:{item['ghsa_id']}",
                source          = "GitHub Advisory",
                title           = item.get("summary", ""),
                description     = item.get("description", "")[:2000],
                severity        = item.get("severity", "UNKNOWN"),
                url             = item.get("html_url", ""),
                published       = item.get("published_at", ""),
                packages        = packages,
                affected_ranges = affected_ranges,
            ))
    except Exception as e:
        log.error(f"GitHub Advisory fetch failed: {e}")
        _FETCH_FAILURES.add("GitHub Advisory")

    log.info(f"GitHub Advisory: {len(advisories)} advisories fetched")
    return advisories


# OSV's /v1/querybatch answers with vulnerability IDS ONLY ({"id", "modified"}):
# no summary, severity or affected ranges. Each new ID needs its own
# /v1/vulns/{id} request before it can be judged. (Until 2026-12-27 the batch
# result was parsed as if it were the full record, so every OSV advisory had no
# title, no severity and no ranges, was scored "not relevant", and was marked
# seen. The channel ran hourly for months and never produced one alert.)
OSV_DETAIL_CAP = 1000        # detail requests per run; the rest wait for the next run
_OSV_RAW_SEEN: set[str] = set()   # raw OSV ids whose detail was fetched this run
_OSV_STATS: dict = {}


def _osv_events_to_ranges(events: list[dict]) -> list[tuple[str, str | None]]:
    """Split an OSV events list into one (specifier, fixed) per introduced…fixed
    interval. A range may hold several intervals; `last_affected` closes one
    inclusively."""
    out: list[tuple[str, str | None]] = []
    introduced: str | None = None
    for ev in events:
        if "introduced" in ev:
            introduced = ev["introduced"]
        elif "fixed" in ev or "last_affected" in ev:
            lo = f">= {introduced}" if introduced and introduced not in ("0", "0.0.0") else ">= 0.0.0"
            if "fixed" in ev:
                out.append((f"{lo}, < {ev['fixed']}", ev["fixed"]))
            else:
                out.append((f"{lo}, <= {ev['last_affected']}", None))
            introduced = None
    if introduced is not None:      # open-ended: no fix yet
        lo = f">= {introduced}" if introduced not in ("0", "0.0.0") else ">= 0.0.0"
        out.append((lo, None))
    return out


def _osv_advisory_id(vuln: dict) -> str:
    """The same advisory must have the same id whichever feed delivers it, so a
    GHSA seen through OSV and through GitHub is one item, one triage file."""
    vid = vuln.get("id", "")
    if vid.startswith("GHSA-"):
        return f"ghsa:{vid}"
    for alias in vuln.get("aliases", []) or []:
        if alias.startswith("GHSA-"):
            return f"ghsa:{alias}"
    return f"osv:{vid}"


def _osv_vuln_to_advisory(vuln: dict) -> Advisory | None:
    """Full OSV record (/v1/vulns/{id}) → Advisory."""
    vid = vuln.get("id", "")
    if not vid:
        return None

    severity    = "UNKNOWN"
    db_specific = vuln.get("database_specific") or {}
    if isinstance(db_specific.get("severity"), str):
        severity = db_specific["severity"]
    if _normalize_severity(severity) == "UNKNOWN":
        for sev_entry in vuln.get("severity", []) or []:
            try:
                base = float(str(sev_entry.get("score", "")).rsplit("/", 1)[-1])
            except (ValueError, IndexError):
                continue
            severity = ("CRITICAL" if base >= 9.0 else "HIGH" if base >= 7.0
                        else "MEDIUM" if base >= 4.0 else "LOW")
            break
    if vid.startswith("MAL-"):      # malicious package: always the top level
        severity = "CRITICAL"

    packages:        list[str]  = []
    affected_ranges: list[dict] = []
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if not pkg.get("name"):
            continue
        eco_raw  = pkg.get("ecosystem", "")
        eco      = _normalize_eco(eco_raw)
        pkg_name = pkg["name"].lower()
        label    = f"{eco_raw}/{pkg['name']}"
        if label not in packages:
            packages.append(label)
        if eco not in INTERNAL_TO_OSV_ECO:
            continue
        for rng in affected.get("ranges", []) or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue            # GIT ranges are commit hashes
            for specifier, fixed in _osv_events_to_ranges(rng.get("events", [])):
                affected_ranges.append({"ecosystem": eco, "name": pkg_name,
                                        "specifier": specifier, "fixed": fixed})

    ghsa = _osv_advisory_id(vuln)
    url  = (f"https://github.com/advisories/{ghsa[5:]}" if ghsa.startswith("ghsa:")
            else f"https://osv.dev/vulnerability/{vid}")
    return Advisory(
        id              = ghsa,
        source          = "OSV",
        title           = vuln.get("summary") or vid,
        description     = (vuln.get("details") or vuln.get("summary") or "")[:2000],
        severity        = severity,
        url             = url,
        published       = vuln.get("published", ""),
        packages        = packages,
        affected_ranges = affected_ranges,
    )


def fetch_osv(installed: dict[str, dict[str, list[tuple[str, str, str]]]],
              skip_ids: set[str] | None = None) -> list[Advisory]:
    """Ask OSV which advisories exist for every package in the stack, then fetch
    the full record of each one not already in `skip_ids` (the seen ids).

    A detail request that fails is reported as an OSV failure and its advisory
    is NOT returned, so it is not marked seen and is asked for again next run.
    """
    skip_ids = skip_ids or set()
    _OSV_RAW_SEEN.clear()
    _OSV_STATS.clear()

    queries = []
    for eco_key, osv_eco in INTERNAL_TO_OSV_ECO.items():
        for pkg in installed.get(eco_key, {}):
            queries.append({"package": {"name": pkg, "ecosystem": osv_eco}})
    if not queries:
        return []

    # ── 1. ids ────────────────────────────────────────────────────────────────
    ids: list[str] = []
    truncated = 0
    for chunk_start in range(0, len(queries), 1000):
        chunk = queries[chunk_start:chunk_start + 1000]
        try:
            resp = httpx.post("https://api.osv.dev/v1/querybatch",
                              json={"queries": chunk}, timeout=60)
            resp.raise_for_status()
            for result in resp.json().get("results", []):
                if result.get("next_page_token"):
                    truncated += 1
                for vuln in result.get("vulns", []) or []:
                    vid = vuln.get("id", "")
                    if vid and vid not in ids:
                        ids.append(vid)
        except Exception as e:
            log.error(f"OSV batch query failed (chunk {chunk_start}): {e}")
            _FETCH_FAILURES.add("OSV")
    if truncated:
        log.warning(f"OSV: {truncated} package(s) have more advisories than one page holds; "
                    f"the extra pages are not read")

    # ── 2. full records for the ids not seen before ───────────────────────────
    todo = [v for v in ids if f"osv:{v}" not in skip_ids and f"ghsa:{v}" not in skip_ids]
    held = max(0, len(todo) - OSV_DETAIL_CAP)
    todo = todo[:OSV_DETAIL_CAP]

    advisories: list[Advisory] = []
    by_id:      set[str]       = set()
    failed = no_ranges = 0
    if todo:
        with httpx.Client(timeout=30) as client:
            for vid in todo:
                try:
                    resp = client.get(f"https://api.osv.dev/v1/vulns/{vid}")
                    resp.raise_for_status()
                    adv = _osv_vuln_to_advisory(resp.json())
                except Exception as e:
                    failed += 1
                    if failed <= 3:
                        log.error(f"OSV detail fetch failed ({vid}): {e}")
                    continue
                _OSV_RAW_SEEN.add(vid)
                if adv is None or adv.id in by_id:
                    continue
                by_id.add(adv.id)
                if not adv.affected_ranges:
                    no_ranges += 1
                advisories.append(adv)
    if failed:
        log.error(f"OSV: {failed} of {len(todo)} detail request(s) failed; those advisories "
                  f"are not marked seen and are retried next run")
        _FETCH_FAILURES.add("OSV")
    if advisories and no_ranges == len(advisories):
        # Every record came back without a version range: the response shape has
        # changed (or is being misread again). Say so; do not pass it off as quiet.
        log.error(f"OSV: none of {len(advisories)} fetched record(s) has a version range — "
                  f"exposure cannot be checked; treating the OSV fetch as failed")
        _FETCH_FAILURES.add("OSV")

    _OSV_STATS.update(ids=len(ids), new=len(todo), held=held, failed=failed,
                      fetched=len(advisories), no_ranges=no_ranges)
    log.info(f"OSV: {len(ids)} advisory id(s) for the stack, {len(todo)} not seen before"
             f"{f' (+{held} held for next run)' if held else ''}, "
             f"{len(advisories)} full record(s) fetched, {no_ranges} without a version range")
    return advisories


def osv_exposed(advisories: list[Advisory], installed: dict) -> list[tuple[Advisory, str, str]]:
    """OSV advisories are found BY installed package and carry version ranges,
    so whether they apply is a version comparison, not a judgement call: no LLM.
    Returns (advisory, reason, severity) for those whose range contains an
    installed version (or whose version could not be compared — unknown is not
    safe). MEDIUM and up only, as for every other source; an advisory with no
    stated severity counts as MEDIUM."""
    out = []
    low = 0
    for adv in advisories:
        hits = check_exposure(adv, installed)
        live = [h for h in hits if h["exposed"] is not False]
        if not live:
            continue
        severity = adv.severity if adv.severity != "UNKNOWN" else "MEDIUM"
        if SEVERITY_RANK[severity] < 2:
            low += 1
            continue
        where = ", ".join(sorted({f"{h['pkg']} {h['version']} in {h['project']}" for h in live}))[:300]
        verb  = "is inside" if any(h["exposed"] for h in live) else "could not be compared with"
        out.append((adv, f"Installed version {verb} the advisory's affected range: {where}.", severity))
    if low:
        log.info(f"OSV: {low} exposed advisory(ies) are LOW severity — not alerted")
    return out


# ── Relevance scoring ─────────────────────────────────────────────────────────
def score_relevance(advisories: list[Advisory], stack_context: str) -> list[tuple[Advisory, str, str]]:
    """
    Ask Claude (Haiku) to assess relevance and confirm severity.
    Returns (advisory, reason, confirmed_severity) for relevant ones only.
    """
    if not advisories:
        return []

    entries = [
        {
            "index":       i,
            "source":      a.source,
            "title":       a.title,
            "severity":    a.severity,
            "packages":    a.packages[:10],
            "description": a.description[:600],
        }
        for i, a in enumerate(advisories)
    ]

    system = f"""You are a security analyst reviewing vulnerability advisories for a solo developer.

{stack_context}

For each advisory, output a JSON array where every element has:
- "index": integer (the advisory's index)
- "relevant": true if it directly affects a package, platform, runtime, or service in the stack above; false otherwise
- "severity": CRITICAL | HIGH | MEDIUM | LOW (confirm or correct the given severity based on the description)
- "reason": one concise sentence — if relevant, why it matters to this stack; if not, why not

Be strict: only mark relevant=true if action may be required. Generic advisories about technologies not in the stack are irrelevant.

Respond with ONLY the JSON array, no other text."""

    BATCH_SIZE   = 25
    all_relevant: list[tuple[Advisory, str, str]] = []

    for batch_start in range(0, len(entries), BATCH_SIZE):
        batch = entries[batch_start:batch_start + BATCH_SIZE]
        try:
            response = anthropic.messages.create(
                model="claude-haiku-4-5",
                max_tokens=4096,
                system=system,
                messages=[{"role": "user", "content": json.dumps(batch, indent=2)}],
            )
            raw_text = response.content[0].text.strip()
            # Strip markdown code fences if the model wrapped the response
            if raw_text.startswith("```"):
                raw_text = raw_text.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
            results = json.loads(raw_text)

            for r in results:
                if r.get("relevant"):
                    adv = advisories[r["index"]]
                    all_relevant.append((adv, r["reason"], r["severity"].upper()))

        except Exception as e:
            log.error(f"Relevance scoring failed (batch {batch_start}–{batch_start + BATCH_SIZE}): {e}")

    log.info(f"Relevance: {len(all_relevant)}/{len(advisories)} marked relevant")
    return all_relevant


# ── Email ─────────────────────────────────────────────────────────────────────
SEVERITY_COLOUR = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#d4ac0d",
}
SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
}


def _exposure_html(hits: list[dict], source: str = "", has_ranges: bool = False) -> str:
    """Render the exposure block for one advisory."""
    if not hits:
        if source in ("CISA", "GitHub Blog", "Bleeping Computer", "Krebs on Security"):
            msg = ("ℹ️ <strong>Exposure check not applicable</strong> — this is a service/incident advisory, "
                   "not a package vulnerability; no version data to compare against your stack.")
        elif has_ranges:
            msg = ("✅ <strong>Not installed</strong> — affected package is not present in any scanned project.")
        else:
            msg = ("ℹ️ <strong>No version data</strong> — affected packages are not in a tracked ecosystem; "
                   "cannot perform automated version check.")
        return f'<p style="background:#f0f0f0;padding:10px;border-radius:4px;margin:8px 0">{msg}</p>'

    exposed     = [h for h in hits if h["exposed"] is True]
    not_exposed = [h for h in hits if h["exposed"] is False]

    if exposed:
        rows = ""
        for h in exposed:
            fix_str = f" → update to <strong>{h['fix']}</strong>" if h["fix"] else " <em>(no fix available yet)</em>"
            rows += f"<li><code>{h['pkg']}@{h['version']}</code> in <strong>{h['project']}</strong>{fix_str}</li>"
        return (f'<div style="background:#fde8e8;padding:10px 14px;border-radius:4px;margin:8px 0">'
                f'⚠️ <strong>YOU ARE EXPOSED</strong><ul style="margin:6px 0 0">{rows}</ul></div>')

    if not_exposed:
        pkgs = ", ".join(f"{h['pkg']}@{h['version']}" for h in not_exposed[:5])
        return (f'<p style="background:#e8f8e8;padding:10px;border-radius:4px;margin:8px 0">'
                f'✅ <strong>Not exposed</strong> — installed versions ({pkgs}) are outside the affected range.</p>')

    # hits exist but all have exposed=None (version parse failed)
    return ('<p style="background:#f0f0f0;padding:10px;border-radius:4px;margin:8px 0">'
            'ℹ️ <strong>Exposure uncertain</strong> — found affected packages installed but could not compare versions.</p>')


def _exposure_text(hits: list[dict], source: str = "", has_ranges: bool = False) -> str:
    if not hits:
        if source in ("CISA", "GitHub Blog", "Bleeping Computer", "Krebs on Security"):
            return "Exposure check not applicable — service/incident advisory; no package version data."
        if has_ranges:
            return "Not installed — affected package is not present in any scanned project."
        return "No version data — affected packages are not in a tracked ecosystem."
    exposed = [h for h in hits if h["exposed"] is True]
    if exposed:
        lines = ["⚠️  YOU ARE EXPOSED:"]
        for h in exposed:
            fix = f" → update to {h['fix']}" if h["fix"] else " (no fix yet)"
            lines.append(f"   {h['pkg']}@{h['version']} in {h['project']}{fix}")
        return "\n".join(lines)
    not_exposed = [h for h in hits if h["exposed"] is False]
    if not_exposed:
        pkgs = ", ".join(f"{h['pkg']}@{h['version']}" for h in not_exposed[:5])
        return f"✅ Not exposed — installed versions ({pkgs}) are outside the affected range."
    return "Exposure: uncertain (could not compare versions)"


def _advisory_html(adv: Advisory, reason: str, severity: str, hits: list[dict]) -> str:
    colour   = SEVERITY_COLOUR.get(severity, "#888")
    emoji    = SEVERITY_EMOJI.get(severity, "⚪")
    pkgs     = ", ".join(adv.packages[:10]) if adv.packages else "—"
    exposure = _exposure_html(hits, source=adv.source, has_ranges=bool(adv.affected_ranges))
    return f"""
<div style="border-left:4px solid {colour}; padding:12px 16px; margin:16px 0; background:#fafafa;">
  <h3 style="margin:0 0 4px; color:{colour}">{emoji} [{severity}] {adv.source}</h3>
  <p style="margin:0 0 8px; font-size:16px; font-weight:bold">{adv.title}</p>
  {exposure}
  <p><strong>Why this matters:</strong> {reason}</p>
  <p><strong>Affected packages:</strong> {pkgs}</p>
  <p><strong>Published:</strong> {adv.published}</p>
  <p style="color:#555">{adv.description}</p>
  <p><a href="{adv.url}">View full advisory →</a></p>
</div>"""


# ── Automated investigation ───────────────────────────────────────────────────
def _extract_cve(adv: Advisory) -> str | None:
    text = f"{adv.title} {adv.description} {adv.url}"
    m = re.search(r'CVE-\d{4}-\d+', text, re.IGNORECASE)
    return m.group(0).upper() if m else None


def generate_investigation(adv: Advisory, hits: list[dict],
                           reason: str, severity: str) -> dict:
    """
    Call Claude Sonnet to produce a structured investigation.
    Returns dict with: impact_summary, proposed_action, upgrade_commands, confidence.
    """
    exposed     = [h for h in hits if h["exposed"] is True]
    not_exposed = [h for h in hits if h["exposed"] is False]
    uncertain   = [h for h in hits if h["exposed"] is None]

    if exposed:
        exposure_summary = "EXPOSED: " + "; ".join(
            f"{h['pkg']}@{h['version']} in {h['project']} (fix: {h['fix'] or 'unknown'})"
            for h in exposed
        )
    elif uncertain:
        exposure_summary = "UNCERTAIN — package installed but version could NOT be compared (treat as possibly affected, do NOT assume safe): " + "; ".join(
            f"{h['pkg']}@{h['version']} in {h['project']} (fix if affected: {h['fix'] or 'unknown'})"
            for h in uncertain
        )
    elif not_exposed:
        exposure_summary = "Not exposed: " + "; ".join(
            f"{h['pkg']}@{h['version']} in {h['project']}"
            for h in not_exposed
        )
    else:
        exposure_summary = "No installed packages matched the affected range."

    # Each hit carries the directory that owns its lock file, so the model
    # targets the ACTUAL install location — which for nested sub-projects
    # (e.g. canopy/frontend) is NOT the project root.
    all_hits = exposed + uncertain + not_exposed
    if all_hits:
        installed_locations = "\n".join(
            f"- {h['pkg']}@{h['version']} found in '{h['project']}' "
            f"(install dir: {h['path']})"
            for h in all_hits
        )
    else:
        installed_locations = "(none — the scan found no copy of the affected package in any project_path)"

    prompt = f"""Advisory: [{severity}] {adv.source}: {adv.title}
URL: {adv.url}
Published: {adv.published}
Affected packages: {', '.join(adv.packages[:10]) or '—'}
Relevance reason: {reason}
Exposure check: {exposure_summary}

Installed locations (authoritative — from the dependency scan, NOT a guess):
{installed_locations}

Description:
{adv.description[:1500]}

Produce a JSON object with these fields:
- "impact_summary": 2-3 sentence plain-English assessment of the real risk to this stack
- "proposed_action": one clear sentence — "No action required" (with reason) or a specific remediation step
- "check_commands": list of read-only shell commands that verify whether the system is actually affected right now. CRITICAL: target ONLY the install dirs listed under "Installed locations" above — do NOT invent or guess other locations, and do NOT substitute a parent/project root for a nested install dir. If Installed locations is "(none)", the package was not found by the scan, so prefer an empty list over guessing where it might be. Commands run automatically and must be safe, non-destructive, and human-readable. Empty list if no meaningful check is possible.
- "upgrade_commands": list of shell commands to remediate, using the exact full install dirs from "Installed locations" above (e.g. `cd <install dir> && ...`). Empty list if no action needed.
- "confidence": "HIGH" | "MEDIUM" | "LOW" — confidence in this assessment

Respond with ONLY the JSON object, no other text."""

    try:
        response = anthropic.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        raw = response.content[0].text.strip()
        if raw.startswith("```"):
            raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
        return json.loads(raw)
    except Exception as e:
        log.error(f"Investigation failed for {adv.id}: {e}")
        return {
            "impact_summary": "Automated investigation failed — review advisory manually.",
            "proposed_action": "Manual review required.",
            "upgrade_commands": [],
            "confidence": "LOW",
        }


def run_check_commands(commands: list[str]) -> list[dict]:
    """
    Run each read-only check command and return results.
    Each result: {"command": str, "stdout": str, "stderr": str, "returncode": int}
    """
    results = []
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=15,
                env={**os.environ, "HOME": str(Path.home())},
            )
            results.append({
                "command":    cmd,
                "stdout":     proc.stdout.strip()[:2000],
                "stderr":     proc.stderr.strip()[:500],
                "returncode": proc.returncode,
            })
            log.info(f"Check command rc={proc.returncode}: {cmd[:60]}")
        except subprocess.TimeoutExpired:
            results.append({"command": cmd, "stdout": "", "stderr": "timed out after 15s", "returncode": -1})
            log.warning(f"Check command timed out: {cmd[:60]}")
        except Exception as e:
            results.append({"command": cmd, "stdout": "", "stderr": str(e), "returncode": -1})
            log.warning(f"Check command failed: {cmd[:60]}: {e}")
    return results


def write_triage_file(adv: Advisory, hits: list[dict], investigation: dict,
                      severity: str, reason: str) -> str:
    """Write a triage markdown file to triage/. Skips if file already exists. Returns filename."""
    TRIAGE_DIR.mkdir(exist_ok=True)

    cve = _extract_cve(adv)
    filename = f"{cve}.md" if cve else f"{re.sub(r'[^a-zA-Z0-9_-]', '_', adv.id)[:60]}.md"
    triage_file = TRIAGE_DIR / filename

    if triage_file.exists():
        log.info(f"Triage file already exists, skipping: {filename}")
        return filename

    exposed     = [h for h in hits if h["exposed"] is True]
    not_exposed = [h for h in hits if h["exposed"] is False]
    uncertain   = [h for h in hits if h["exposed"] is None]

    if exposed:
        status = "⚠️ Exposed"
        exposure_md = "\n".join(
            f"- `{h['pkg']}@{h['version']}` in **{h['project']}** (`{h['path']}`) — fix: `{h['fix'] or 'unknown'}`"
            for h in exposed
        )
    elif uncertain:
        # Package IS installed but its version could not be compared against the
        # affected range (e.g. unparseable specifier). This is UNKNOWN, not safe —
        # surface it loudly rather than silently treating it as "not installed".
        status = "❓ Exposure uncertain — MANUAL REVIEW"
        exposure_md = "\n".join(
            f"- `{h['pkg']}@{h['version']}` in **{h['project']}** (`{h['path']}`) — installed, but version "
            f"could not be compared against the affected range (fix if affected: `{h['fix'] or 'unknown'}`)"
            for h in uncertain
        )
    elif not_exposed:
        status = "✅ Not affected"
        exposure_md = "\n".join(
            f"- `{h['pkg']}@{h['version']}` in **{h['project']}** — outside affected range"
            for h in not_exposed
        )
    elif adv.affected_ranges:
        status = "✅ Not installed"
        exposure_md = "Affected package is not present in any scanned project."
    else:
        status = "❓ Unknown"
        exposure_md = "Affected packages are not in a tracked ecosystem; no automated version check performed."

    commands_section = ""
    cmds = investigation.get("upgrade_commands", [])
    if cmds:
        commands_section = "\n## Remediation Commands\n\n```sh\n" + "\n".join(cmds) + "\n```\n"

    refs = f"- {adv.url}\n"
    if cve:
        refs += f"- https://nvd.nist.gov/vuln/detail/{cve}\n"

    content = f"""# {adv.title}

**Advisory ID:** {adv.id}
**Date reviewed:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}
**Source:** {adv.source} · **Severity:** {severity}
**Status:** {status} · **Confidence:** {investigation.get('confidence', '—')}

## Summary

{investigation.get('impact_summary', adv.description[:500])}

## Exposure

{exposure_md}

## Proposed Action

{investigation.get('proposed_action', '—')}
{commands_section}
## Why Flagged

{reason}

## Resolution

_No action taken yet._

## References

{refs}"""

    triage_file.write_text(content)
    log.info(f"Triage file written: {filename}")
    return filename


def update_recent(new_entries: list[dict]):
    """Prepend new alert entries to recent.json and rewrite RECENT.md. Keeps last MAX_RECENT."""
    TRIAGE_DIR.mkdir(exist_ok=True)
    existing: list[dict] = []
    if RECENT_JSON.exists():
        try:
            existing = json.loads(RECENT_JSON.read_text())
        except Exception:
            pass
    combined = (new_entries + existing)[:MAX_RECENT]
    RECENT_JSON.write_text(json.dumps(combined, indent=2))

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = "".join(
        f"| {e['date']} | {e['severity']} | {e['title'][:65]} | [{e['filename']}]({e['filename']}) |\n"
        for e in combined
    )
    RECENT_MD.write_text(
        f"# Recent Alerts\n\n_Last updated: {now_str}_\n\n"
        f"| Date (UTC) | Severity | Title | Triage File |\n"
        f"|---|---|---|---|\n"
        f"{rows}"
    )
    log.info(f"RECENT.md updated ({len(combined)} entries)")


def _investigation_html(investigation: dict, check_results: list[dict] | None = None) -> str:
    action   = investigation.get("proposed_action", "—")
    summary  = investigation.get("impact_summary", "")
    cmds     = investigation.get("upgrade_commands", [])
    conf     = investigation.get("confidence", "—")

    checks_html = ""
    if check_results:
        rows = ""
        for r in check_results:
            output = r["stdout"] or r["stderr"] or "(no output)"
            rc_color = "#c0392b" if r["returncode"] not in (0, 1) else "#333"
            rows += (
                f'<div style="margin:6px 0">'
                f'<code style="background:#e8e8e8;padding:2px 5px;border-radius:3px">{r["command"]}</code>'
                f'<pre style="margin:4px 0 0;background:#f8f8f8;padding:8px;border-radius:3px;'
                f'font-size:12px;overflow-x:auto;color:{rc_color}">{output}</pre>'
                f'</div>'
            )
        checks_html = (
            f'<p style="margin:8px 0 4px"><strong>✅ Live checks run:</strong></p>'
            f'{rows}'
        )

    cmd_html = ""
    if cmds:
        cmd_list = "".join(f"<li><code>{c}</code></li>" for c in cmds)
        cmd_html = f"<p><strong>Remediation commands:</strong></p><ul>{cmd_list}</ul>"

    return f"""
<div style="background:#f0f4ff;border-left:4px solid #3b5bdb;padding:12px 16px;margin:12px 0;border-radius:0 4px 4px 0">
  <p style="margin:0 0 6px"><strong>🔍 Investigation (confidence: {conf})</strong></p>
  <p style="margin:0 0 6px">{summary}</p>
  <p style="margin:0 0 4px"><strong>Proposed action:</strong> {action}</p>
  {checks_html}
  {cmd_html}
</div>"""


def _is_no_action_needed(adv: Advisory, hits: list[dict]) -> bool:
    """True when this package advisory has a definitive "you're fine, no action"
    answer — either the affected package is not installed, or it is installed but
    every installed version sits outside the affected range.

    Withholds the email in both the "Not installed" and "Not affected" cases, which
    are the bulk of the inbox noise. Still emails when:
      - affected_ranges is empty — a service/incident advisory (CISA, GitHub Blog,
        Bleeping, Krebs) with no version data to clear it; always surfaced.
      - any installed version is actually exposed (exposed is True).
      - exposure is uncertain (exposed is None — version parse failed); we fail loud
        and email rather than silently clearing something we couldn't evaluate.

    Suppressed advisories still get full investigation, live checks, triage files,
    RECENT.md entries and log lines — only the email is withheld.
    """
    if not adv.affected_ranges:
        return False              # incident/service advisory — no version data to clear it
    if not hits:
        return True               # affected package not installed in any scanned project
    return all(h["exposed"] is False for h in hits)  # installed, but every version is safe


# Advisories routed to the daily digest during this run; main() persists them
# in state.json so they survive until the digest is actually delivered.
_DIGEST_QUEUE: list[dict] = []


def _email_route(adv: Advisory, severity: str, hits: list[dict]) -> str:
    """"now" = its own email this run; "digest" = listed in the daily digest.

    Immediate email is kept for the two cases that cannot wait a day:
      - a CRITICAL/HIGH advisory where an installed version is exposed, or
        could not be compared (uncertain is never treated as safe);
      - CRITICAL incident news with no version data (supply-chain compromises).
    A Windows-only package advisory goes to the digest: nothing here runs Windows.
    Exposed advisories also appear in the digest's live list every day until
    the lockfiles clear them, so nothing routed to "digest" is dropped.
    """
    if severity not in ("CRITICAL", "HIGH"):
        return "digest"
    if not adv.affected_ranges:
        return "now" if severity == "CRITICAL" else "digest"
    if re.search(r"(?<!non-)\bWindows\b", adv.title) and sys.platform != "win32":
        return "digest"
    return "now"


def _queue_for_digest(adv: Advisory, severity: str, reason: str, filename: str,
                      hits: list[dict]) -> None:
    _DIGEST_QUEUE.append({
        "queued":   datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "severity": severity,
        "source":   adv.source,
        "title":    adv.title,
        "url":      adv.url,
        "reason":   reason,
        "filename": filename,
        "kind":     "package" if adv.affected_ranges else "news",
        "exposure": _exposure_text(hits, source=adv.source, has_ranges=bool(adv.affected_ranges)),
    })
    log.info(f"Queued for daily digest: [{severity}] {adv.id} — {adv.title[:70]}")


def send_alerts(to_notify: list[tuple[Advisory, str, str]],
                installed: dict[str, dict[str, list[tuple[str, str, str]]]]) -> tuple[int, int]:
    """
    Investigate every relevant advisory and write its triage file, then route
    it (see _email_route): its own email now, or the daily digest.
    Subject line is prefixed with ⚠️ EXPOSED when exposure is confirmed.

    Advisories with a definitive no-action verdict (affected package not installed,
    or installed but on a safe version) are investigated and logged in full but
    generate no email. Returns (emails_sent, advisories_suppressed).
    """
    critical_high = [(a, r, s) for a, r, s in to_notify if s in ("CRITICAL", "HIGH")]
    medium        = [(a, r, s) for a, r, s in to_notify if s == "MEDIUM"]
    recent_entries: list[dict] = []
    emails_sent  = 0
    suppressed   = 0

    for adv, reason, severity in critical_high:
        hits          = check_exposure(adv, installed)
        investigation = generate_investigation(adv, hits, reason, severity)
        check_results = run_check_commands(investigation.get("check_commands", []))
        filename      = write_triage_file(adv, hits, investigation, severity, reason)

        # Triage file + RECENT.md entry are written regardless of whether we email,
        # so the investigative trail is preserved for every advisory.
        if filename:
            recent_entries.append({
                "date":     datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
                "severity": severity,
                "title":    adv.title,
                "filename": filename,
            })

        if _is_no_action_needed(adv, hits):
            suppressed += 1
            log.info(f"Email suppressed (no action needed — not installed or not affected): "
                     f"[{severity}] {adv.id} — {adv.title[:70]}")
            continue

        if _email_route(adv, severity, hits) == "digest":
            _queue_for_digest(adv, severity, reason, filename, hits)
            continue

        is_exposed  = any(h["exposed"] is True for h in hits)
        emoji       = SEVERITY_EMOJI.get(severity, "⚪")
        exposed_tag = "⚠️ EXPOSED · " if is_exposed else ""
        subject     = f"{exposed_tag}{emoji} [{severity}] {adv.source}: {adv.title[:70]}"

        inv_text = (f"\n--- Investigation (confidence: {investigation.get('confidence','—')}) ---\n"
                    f"{investigation.get('impact_summary','')}\n\n"
                    f"Proposed action: {investigation.get('proposed_action','—')}\n")
        if check_results:
            inv_text += "\nLive checks:\n"
            for r in check_results:
                output = r["stdout"] or r["stderr"] or "(no output)"
                inv_text += f"  $ {r['command']}\n    {output[:300]}\n"
        cmds = investigation.get("upgrade_commands", [])
        if cmds:
            inv_text += "Remediation commands:\n" + "\n".join(f"  {c}" for c in cmds) + "\n"

        triage_html = (f'<p style="background:#f5f5f5;padding:6px 10px;border-radius:3px;'
                       f'font-family:monospace;font-size:13px">📁 Triage: <code>triage/{filename}</code></p>'
                       ) if filename else ""
        triage_text = f"\nTriage: triage/{filename}\n" if filename else ""

        html = f"""<!DOCTYPE html><html><body style="font-family:sans-serif;max-width:700px;margin:0 auto;padding:20px">
  <h2 style="color:{SEVERITY_COLOUR.get(severity,'#333')}">Security Alert</h2>
  {_advisory_html(adv, reason, severity, hits)}
  {triage_html}
  {_investigation_html(investigation, check_results)}
  <p style="color:#999;font-size:12px;margin-top:32px">Security Monitor · every 60 min</p>
</body></html>"""

        text = (f"[{severity}] {adv.source}: {adv.title}\n\n"
                f"{_exposure_text(hits, source=adv.source, has_ranges=bool(adv.affected_ranges))}\n"
                f"{inv_text}"
                f"{triage_text}\n"
                f"Why this matters: {reason}\n"
                f"Packages: {', '.join(adv.packages[:10]) or '—'}\n"
                f"Published: {adv.published}\n\n"
                f"{adv.description}\n\n{adv.url}")
        try:
            _send(subject, html, text)
            emails_sent += 1
        except Exception as e:
            # A send failure must not end the run: state would not be saved and
            # the alert would be lost. Its triage file is already written; put
            # it in the daily digest, which retries until it is delivered.
            log.error(f"Alert email FAILED to send, moved to the digest: {adv.id}: "
                      f"{type(e).__name__}: {e}")
            _queue_for_digest(adv, severity, reason, filename, hits)

    # MEDIUM never gets its own email: an exposed one shows in the digest's live
    # list (from its triage file) for as long as it stays exposed.
    for adv, reason, severity in medium:
        hits          = check_exposure(adv, installed)
        investigation = generate_investigation(adv, hits, reason, severity)
        run_check_commands(investigation.get("check_commands", []))
        filename      = write_triage_file(adv, hits, investigation, severity, reason)

        # Triage file + RECENT.md entry are recorded for every advisory, even
        # those that never reach an email, so the investigative trail is preserved.
        if filename:
            recent_entries.append({
                "date":     datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
                "severity": severity,
                "title":    adv.title,
                "filename": filename,
            })

        if _is_no_action_needed(adv, hits):
            suppressed += 1
            log.info(f"Digest entry suppressed (no action needed — not installed or not affected): "
                     f"[{severity}] {adv.id} — {adv.title[:70]}")
            continue

        _queue_for_digest(adv, severity, reason, filename, hits)

    if recent_entries:
        update_recent(recent_entries)

    return emails_sent, suppressed


def _send(subject: str, body_html: str, body_text: str):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = FASTMAIL_USER
    msg["To"]      = FASTMAIL_USER
    msg.attach(MIMEText(body_text, "plain"))
    msg.attach(MIMEText(body_html, "html"))

    with smtplib.SMTP("smtp.fastmail.com", 587) as server:
        server.ehlo()
        server.starttls()
        server.login(FASTMAIL_USER, FASTMAIL_APP_PASSWORD)
        server.sendmail(FASTMAIL_USER, FASTMAIL_USER, msg.as_string())

    log.info(f"Email sent: {subject[:80]}")


# ── Advisory ledger + daily digest ────────────────────────────────────────────
# Local hour from which the first run of the day sends the digest. The digest
# goes out EVERY day, also when nothing is live: it is the heartbeat that says
# the scanner and the ledger ran. A day without one means the job is down.
DIGEST_HOUR = 7


def _run_reconcile(dry_run: bool = False) -> tuple[dict | None, str | None]:
    """Re-check every triage file against today's lockfiles. Returns
    (ledger, None) or (None, error) — a crash is reported, never swallowed."""
    try:
        ledger = reconcile.run(dry_run=dry_run, token=GITHUB_TOKEN)
    except Exception as e:
        log.error(f"Reconcile FAILED: {type(e).__name__}: {e}")
        return None, f"{type(e).__name__}: {e}"
    c = ledger["counts"]
    log.info(f"Reconcile: {c['live_act']} to act on, {c['live_low']} low, {c['accepted']} accepted, "
             f"{c['unverified']} unverified, {c['cleared']} cleared, {c['watched']} watched; "
             f"{c['triage_files_updated']} triage file(s) updated, {c['advisories_fetched']} range(s) fetched")
    for err in ledger["errors"]:
        log.error(f"Reconcile: {err}")
    return ledger, None


def build_digest(state: dict, ledger: dict | None, ledger_error: str | None) -> tuple[str, str]:
    """(subject, plain-text body) for the daily digest."""
    today  = datetime.now().strftime("%Y-%m-%d")
    queue  = state.get("digest_queue", [])
    since  = state.get("last_digest_date") or today
    lines  = [f"Security digest — {today}", "=" * 60, ""]

    if ledger is None:
        problem = True
        counts  = "RECONCILE FAILED"
        lines += ["!! RECONCILE FAILED — the live list below is MISSING, not empty.",
                  f"   {ledger_error}",
                  "   Run: ~/.venv/bin/python ~/security-alerts/reconcile.py run --dry-run", ""]
    else:
        c = ledger["counts"]
        problem = bool(ledger["errors"]) or c["unverified"] > 0
        counts  = f"{c['live_act']} to act on, {c['live_low']} low, {c['unverified']} unverified"
        lines  += [reconcile.render_report(ledger, cleared_since=since), ""]

    lines += ["-" * 60, f"NEW SINCE LAST DIGEST ({len(queue)}) — advisories and incident news, not yet acted on:"]
    for q in sorted(queue, key=lambda q: -SEVERITY_RANK.get(q["severity"], 0)):
        lines += [f"- [{q['severity']}] {q['source']}: {q['title'][:110]}", f"    {q['url']}"]
        if q.get("kind") == "package":
            lines += [f"    {q['exposure'].splitlines()[0]}"]
        if q.get("filename"):
            lines += [f"    triage/{q['filename']}"]
    if not queue:
        lines += ["  none"]

    failing = state.get("fetch_failures", {})
    if failing:
        problem = True
        lines += ["", "-" * 60, "!! SOURCES FAILING — the scanner is not seeing these:"]
        for src, s in failing.items():
            lines += [f"- {src}: {s['runs']} run(s) in a row, since {_fmt_local(s['since'])}"]

    lines += ["", "-" * 60,
              f"Heartbeat: scanner ran {datetime.now().strftime('%Y-%m-%d %H:%M')} local; "
              f"previous digest {state.get('last_digest_date') or 'never'}.",
              "Demote or accept an alert:  ~/security-alerts/reconcile.py mark GHSA-… "
              "--not-reachable \"evidence\"   |   --accept \"reason\"",
              "Security Monitor · scans every 60 min · this digest once a day"]
    subject = f"{'⚠️ ' if problem else ''}Security digest — {counts}" + (f", {len(queue)} new" if queue else "")
    return subject, "\n".join(lines)


def maybe_send_digest(state: dict, ledger: dict | None, ledger_error: str | None) -> bool:
    """Send the daily digest if it is due. On a send failure the queue and the
    date are left untouched, so the next hourly run tries again."""
    now   = datetime.now()
    today = now.strftime("%Y-%m-%d")
    if now.hour < DIGEST_HOUR or state.get("last_digest_date") == today:
        return False
    subject, text = build_digest(state, ledger, ledger_error)
    html = ('<!DOCTYPE html><html><body><pre style="font-family:ui-monospace,Menlo,monospace;'
            'font-size:13px;white-space:pre-wrap">'
            + text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            + "</pre></body></html>")
    try:
        _send(subject, html, text)
    except Exception as e:
        log.error(f"Daily digest FAILED to send (will retry next run): {type(e).__name__}: {e}")
        return False
    state["last_digest_date"] = today
    state["digest_queue"]     = []
    return True


def _fmt_local(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return iso


def track_fetch_health(state: dict, failed: set[str], now: datetime) -> bool:
    """Record this run's fetch failures in state and alert on a total outage.

    Returns True when EVERY source failed (the run saw nothing).

    The alert usually cannot be delivered while the outage lasts (no network
    means no SMTP either), so the outage is kept in state["fetch_outage"] until
    an email about it has actually been sent: either the "all sources failed"
    alert during it, or the "was blind from … to …" notice on the first run
    that can reach anything again. A send failure leaves it pending.
    """
    # Per-source streaks, shown in the daily digest (a feed that has moved
    # fails forever while the others keep the run looking healthy).
    streaks = state.get("fetch_failures", {})
    for src in FETCH_SOURCES:
        if src in failed:
            s = streaks.setdefault(src, {"since": now.isoformat(), "runs": 0})
            s["runs"] += 1
        else:
            streaks.pop(src, None)
    state["fetch_failures"] = streaks

    all_failed = len(failed) == len(FETCH_SOURCES)
    outage     = state.get("fetch_outage")

    if all_failed:
        if outage is None or outage.get("ended"):
            outage = {"since": now.isoformat(), "runs": 0, "alerted": False}
        outage["runs"] += 1
        state["fetch_outage"] = outage
        log.error(f"ALL {len(FETCH_SOURCES)} SOURCES FAILED — this run saw nothing "
                  f"(run {outage['runs']} of this outage, since {_fmt_local(outage['since'])}). "
                  f"Advisory cursor held.")
        if not outage["alerted"]:
            text = (f"Every source failed to fetch ({', '.join(FETCH_SOURCES)}).\n"
                    f"The scanner has seen NOTHING since {_fmt_local(outage['since'])} local.\n"
                    f"The advisory cursor is held, so the missed window is fetched once a source answers.\n"
                    f"Log: {LOG_FILE}")
            try:
                _send("⚠️ Security monitor — ALL SOURCES FAILED, scanner is blind",
                      f"<pre>{text}</pre>", text)
                outage["alerted"] = True
            except Exception as e:
                log.error(f"Outage alert could not be sent (kept pending): {type(e).__name__}: {e}")
        return True

    if outage:
        outage.setdefault("ended", now.isoformat())
        still = f" Still failing: {', '.join(sorted(failed))}." if failed else ""
        text = (f"The scanner could not reach ANY source from {_fmt_local(outage['since'])} "
                f"to {_fmt_local(outage['ended'])} local ({outage['runs']} run(s)).\n"
                f"It saw nothing in that time. Sources answer again as of this run.{still}\n"
                f"The advisory cursor was held, so advisories published during the outage "
                f"are fetched from this run on.\nLog: {LOG_FILE}")
        try:
            _send(f"⚠️ Security monitor — was blind for {outage['runs']} run(s), now recovered",
                  f"<pre>{text}</pre>", text)
            state.pop("fetch_outage", None)
        except Exception as e:
            log.error(f"Outage notice could not be sent (kept pending): {type(e).__name__}: {e}")
    return False


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    log.info("=== Security Monitor run started ===")
    run_started = datetime.now(timezone.utc)

    # ── digest preview: print, send nothing, write nothing ────────────────────
    if "--digest-preview" in sys.argv:
        ledger, ledger_error = _run_reconcile(dry_run=True)
        subject, text = build_digest(load_state(), ledger, ledger_error)
        print(f"Subject: {subject}\n\n{text}")
        sys.exit(0)

    # ── test mode ─────────────────────────────────────────────────────────────
    if "--test" in sys.argv:
        log.info("Test mode: sending test email...")
        _send(
            subject   = "🔧 Security Monitor — connectivity test",
            body_html = "<p>Security monitor is correctly configured. Email delivery is working.</p>",
            body_text = "Security monitor is correctly configured. Email delivery is working.",
        )
        log.info("Test email sent successfully.")
        sys.exit(0)

    state    = load_state()
    seen_ids = set(state.get("seen_ids", []))

    last_run_str = state.get("last_run")
    since: datetime | None = None
    if last_run_str:
        since = datetime.fromisoformat(last_run_str)
    else:
        log.info("First run — looking back 4 hours for recent advisories")
        since = datetime.now(timezone.utc) - timedelta(hours=4)

    # ── Build installed versions first (needed for stack context and OSV queries) ─
    log.info("Scanning installed package versions...")
    installed = build_installed_versions()

    # Build stack context for Haiku relevance scoring
    stack_context = build_stack_context(installed=installed)

    # Supplement installed with any package.json/requirements.txt entries not in lockfiles
    # (important for packages declared but not yet resolved to a lockfile)
    augmented = {eco: dict(pkgs) for eco, pkgs in installed.items()}
    for raw_path in reconcile.project_paths(STACK_FILE):
        project = Path(raw_path).expanduser()
        for pkg_file in project.rglob("package.json"):
            if "node_modules" in pkg_file.parts or ".claude" in pkg_file.parts:
                continue
            try:
                data = json.loads(pkg_file.read_text())
                for section in ("dependencies", "devDependencies"):
                    for pkg in data.get(section, {}):
                        augmented.setdefault("npm", {}).setdefault(pkg.lower(), [])
            except Exception:
                pass
        for req_file in project.rglob("requirements.txt"):
            if ".claude" in req_file.parts:
                continue
            try:
                for line in req_file.read_text().splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    pkg = line.split("==")[0].split(">=")[0].split("<=")[0] \
                               .split("~=")[0].split("[")[0].split(";")[0].strip()
                    if pkg:
                        augmented.setdefault("pypi", {}).setdefault(pkg.lower(), [])
            except Exception:
                pass

    eco_summary = ", ".join(f"{k}={len(v)}" for k, v in sorted(augmented.items()))
    log.info(f"Stack: {eco_summary}, context={len(stack_context)} chars")

    # ── Fetch ──────────────────────────────────────────────────────────────────
    all_advisories: list[Advisory] = []
    all_advisories.extend(fetch_cisa())
    all_advisories.extend(fetch_github_blog())
    all_advisories.extend(fetch_bleeping_computer())
    all_advisories.extend(fetch_krebs())
    all_advisories.extend(fetch_github_advisories(since))
    # One-time: before 2026-12-27 OSV ids were marked seen without their record
    # ever being read (see fetch_osv). Forget them so each is judged once.
    if not state.get("osv_records_read"):
        stale = {i for i in seen_ids if i.startswith("osv:")}
        seen_ids -= stale
        log.info(f"OSV: forgetting {len(stale)} id(s) that were marked seen without being read")
    all_advisories.extend(fetch_osv(augmented, skip_ids=seen_ids))

    failed     = set(_FETCH_FAILURES)
    all_failed = track_fetch_health(state, failed, run_started)
    if failed and not all_failed:
        log.warning(f"{len(failed)} of {len(FETCH_SOURCES)} sources failed this run: {', '.join(sorted(failed))}")

    new_advisories = [a for a in all_advisories if a.id not in seen_ids]
    already_seen_count = len(all_advisories) - len(new_advisories)
    log.info(
        f"Total fetched: {len(all_advisories)}, "
        f"already seen: {already_seen_count}, "
        f"new: {len(new_advisories)} "
        f"(seen_ids in state: {len(seen_ids)})"
    )

    for adv in all_advisories:
        seen_ids.add(adv.id)
    seen_ids.update(f"osv:{vid}" for vid in _OSV_RAW_SEEN)
    if "OSV" not in failed:
        state["osv_records_read"] = True

    # ── Score relevance ────────────────────────────────────────────────────────
    to_notify: list[tuple[Advisory, str, str]] = []
    # OSV: decided by version comparison (osv_exposed), never by the LLM.
    osv_new        = [a for a in new_advisories if a.source == "OSV"]
    new_advisories = [a for a in new_advisories if a.source != "OSV"]
    osv_hits       = osv_exposed(osv_new, installed)
    if osv_new:
        log.info(f"OSV: {len(osv_new)} new advisory(ies) checked against installed versions, "
                 f"{len(osv_hits)} exposed at MEDIUM or above")
    to_notify.extend(osv_hits)

    if new_advisories:
        candidates = [a for a in new_advisories if SEVERITY_RANK.get(a.severity, 0) >= 2 or a.severity == "UNKNOWN"]
        log.info(f"Candidates for relevance scoring (MEDIUM+ or UNKNOWN): {len(candidates)}")

        if candidates:
            relevant  = score_relevance(candidates, stack_context)
            to_notify += [(a, r, s) for a, r, s in relevant if SEVERITY_RANK.get(s, 0) >= 2]

    # ── Notify ─────────────────────────────────────────────────────────────────
    emails_sent = 0
    suppressed  = 0
    if to_notify:
        log.info(f"Processing {len(to_notify)} relevant advisories...")
        emails_sent, suppressed = send_alerts(to_notify, installed)
    else:
        log.info("No relevant alerts this run.")

    # ── Ledger + daily digest ──────────────────────────────────────────────────
    # After the new advisories have their triage files, so they are reconciled
    # in the same run. Runs every hour even when nothing new was fetched: the
    # lockfiles may have changed.
    state["digest_queue"] = state.get("digest_queue", []) + _DIGEST_QUEUE
    ledger, ledger_error  = _run_reconcile()
    digest_sent           = maybe_send_digest(state, ledger, ledger_error)

    # ── Save state ─────────────────────────────────────────────────────────────
    # The cursor is the START of this run (anything published while it ran is
    # asked for again next time) and only moves when the advisory fetch worked.
    cursor_held = "GitHub Advisory" in failed
    state["seen_ids"] = list(seen_ids)
    save_state(state, cursor=None if cursor_held else run_started)

    log.info(f"=== Run complete. {emails_sent} immediate email(s) sent, "
             f"{len(_DIGEST_QUEUE)} queued for the digest "
             f"({len(state['digest_queue'])} waiting), "
             f"{suppressed} suppressed (no action — not installed / not affected). "
             f"{len(to_notify)} relevant advisories investigated. "
             f"Daily digest: {'sent' if digest_sent else 'not due / not sent'}. "
             f"Sources: {len(FETCH_SOURCES) - len(failed)}/{len(FETCH_SOURCES)} ok"
             f"{' — failed: ' + ', '.join(sorted(failed)) if failed else ''}"
             f"{'; advisory cursor HELD' if cursor_held else ''}. ===\n")

    if all_failed:
        sys.exit(1)   # explicit failure for launchd: the run did no work


if __name__ == "__main__":
    main()
