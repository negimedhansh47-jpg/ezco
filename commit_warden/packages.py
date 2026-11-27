"""Package check: flags dependencies that don't exist, are brand new, are barely used,
or have a name very close to a popular package (typosquatting / AI hallucination)."""

import difflib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

NEW_DAYS = 30          # younger than this = suspicious
LOW_DOWNLOADS = 500    # fewer weekly downloads than this = suspicious
LOOKALIKE_CUTOFF = 0.85

# Names are checked before they go into a URL, so a crafted file can't change the request.
VALID_NAME = {
    "pypi": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "npm": re.compile(r"^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$", re.IGNORECASE),
}


def normalize(name):
    """PyPI treats '-', '_' and '.' as the same, and ignores case."""
    return re.sub(r"[-_.]+", "-", name).lower()


POPULAR_PYPI = [normalize(n) for n in json.loads(
    (Path(__file__).parent / "data" / "popular_pypi.json").read_text())]
POPULAR_PYPI_SET = set(POPULAR_PYPI)  # fast "is it popular?" lookups


# ---------- reading dependency files ----------

def parse_requirements(text):
    names = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):  # skips -r, -e, --index-url lines
            continue
        name = re.split(r"[\s\[<>=!~;@]", line, maxsplit=1)[0]
        # URLs, git links and local paths don't come from PyPI, so there is nothing to look up
        if "://" in line or "@" in line or any(c in name for c in "/\\:"):
            continue
        if name:
            names.append(name)
    return names


def parse_package_json(text):
    data = json.loads(text)
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    # skip "file:", "link:", "workspace:", "npm:" aliases, git and GitHub ("user/repo") versions
    return [name for name, version in deps.items()
            if isinstance(version, str) and ":" not in version and "/" not in version]


# ---------- talking to the registries ----------

def fetch_json(url):
    """Return the parsed JSON, or None if the server says 404 (not found)."""
    request = urllib.request.Request(url, headers={"User-Agent": "commit-warden"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def pypi_info(name):
    data = fetch_json(f"https://pypi.org/pypi/{name}/json")
    if data is None:
        return None
    upload_times = [parse_time(f["upload_time_iso_8601"])
                    for files in data["releases"].values() for f in files]
    try:
        stats = fetch_json(f"https://pypistats.org/api/packages/{normalize(name)}/recent")
        downloads = stats["data"]["last_week"] if stats else None
    except (urllib.error.URLError, KeyError, ValueError):
        downloads = None  # stats are a bonus; never fail the check because of them
    return {"created": min(upload_times) if upload_times else None,
            "weekly_downloads": downloads}


def npm_info(name):
    data = fetch_json("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
    if data is None:
        return None
    created = data.get("time", {}).get("created")
    try:
        stats = fetch_json("https://api.npmjs.org/downloads/point/last-week/"
                           + urllib.parse.quote(name, safe="@/"))
        downloads = stats["downloads"] if stats else None
    except (urllib.error.URLError, KeyError, ValueError):
        downloads = None
    return {"created": parse_time(created) if created else None,
            "weekly_downloads": downloads}


# ---------- deciding what is suspicious ----------

def assess(name, ecosystem, info, now=None):
    """Return a list of (severity, reason). Pure logic, no network, so it is easy to test."""
    if info is None:
        reason = f"does not exist on {ecosystem} - possibly invented by an AI"
        if ecosystem == "pypi":
            match = difflib.get_close_matches(normalize(name), POPULAR_PYPI, n=1, cutoff=LOOKALIKE_CUTOFF)
            if match:
                reason += f" (did you mean '{match[0]}'?)"
        return [("BLOCK", reason)]
    now = now or datetime.now(timezone.utc)
    problems = []
    if info["created"] and (now - info["created"]).days < NEW_DAYS:
        problems.append(("WARN", f"first published only {(now - info['created']).days} days ago"))
    if info["weekly_downloads"] is not None and info["weekly_downloads"] < LOW_DOWNLOADS:
        problems.append(("WARN", f"only {info['weekly_downloads']} downloads last week"))
    # shortcut: lookalike check is PyPI-only (no free npm top-list bundled yet); add npm list if time allows
    if ecosystem == "pypi" and normalize(name) not in POPULAR_PYPI_SET:
        match = difflib.get_close_matches(normalize(name), POPULAR_PYPI, n=1, cutoff=LOOKALIKE_CUTOFF)
        if match:
            problems.append(("WARN", f"name is very close to popular package '{match[0]}' - typo?"))
    return problems


def info_missing_but_private(name, ecosystem, problems):
    """Scoped npm packages (@company/x) are often private, so a 404 is not proof of an AI invention."""
    return ecosystem == "npm" and name.startswith("@") and problems and problems[0][0] == "BLOCK"


def check_one(name, ecosystem):
    """Look up one package and return its findings as dicts."""
    if not VALID_NAME[ecosystem].match(name):
        problems = [("WARN", "not a valid package name")]
    elif ecosystem == "pypi" and normalize(name) in POPULAR_PYPI_SET:
        problems = []  # top-5000 package: known to exist and not new, so skip the slow lookup
    else:
        try:
            info = (pypi_info if ecosystem == "pypi" else npm_info)(name)
            problems = assess(name, ecosystem, info)
        except Exception as error:  # network or registry trouble must never crash the commit
            problems = [("WARN", f"could not check this package ({type(error).__name__})")]
        if info_missing_but_private(name, ecosystem, problems):
            problems = [("WARN", "not on public npm - fine if it is your private package")]
    return [{"severity": s, "where": f"{ecosystem} package '{name}'", "reason": r}
            for s, r in problems]


def check_packages(packages):
    """packages = list of (name, ecosystem). Checked in parallel threads,
    since each lookup mostly waits on the network."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = pool.map(lambda p: check_one(*p), packages)
    return [finding for result in results for finding in result]
