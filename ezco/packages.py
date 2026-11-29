"""Package check: flags dependencies that don't exist, are brand new, are barely used,
or have a name very close to a popular package (typosquatting / AI hallucination)."""

import difflib
import json
import re
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from ezco import mcp_check

NEW_DAYS = 30          # younger than this = suspicious
LOW_DOWNLOADS = 500    # fewer weekly downloads than this = suspicious
LOOKALIKE_CUTOFF = 0.75  # loose first filter; edit_distance() makes the real decision
# The agent gate sets this: there a name that is both brand new and barely used is a BLOCK, because an attacker
# registering a name AIs invent looks exactly like that. Commit and scan keep it a WARN (the install already ran).
STRICT_NEW = False
UNCHECKED = "could not check this package"

# Names are checked before they go into a URL, so a crafted file can't change the request.
VALID_NAME = {
    "pypi": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "npm": re.compile(r"^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$", re.IGNORECASE),
}


def normalize(name, ecosystem="pypi"):
    """PyPI treats '-', '_' and '.' as the same and ignores case. npm names are already lowercase."""
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name.lower()


def load_popular(ecosystem):
    names = json.loads((Path(__file__).parent / "data" / f"popular_{ecosystem}.json").read_text())
    return [normalize(n, ecosystem) for n in names]


# Top 5,000 packages per registry (by downloads). Used to skip slow lookups and to spot typos.
POPULAR = {"pypi": load_popular("pypi"), "npm": load_popular("npm")}
POPULAR_SET = {eco: set(names) for eco, names in POPULAR.items()}  # fast "is it popular?" lookups
# ezco itself: new and small on PyPI, so it tripped its own typo rule (close to 'ecos', no download record)
POPULAR_SET["pypi"].add("ezco")
# Your own trusted names, one per line (your new package, last week's library). In your home folder, not the repo:
# a cloned repo could ship its own allow file for the package it wants an agent to install.
ALLOW_FILE = Path.home() / ".ezco-allow"


def allowed(name, ecosystem):
    try:
        lines = mcp_check.decode(ALLOW_FILE.read_bytes()).lstrip(chr(0xFEFF)).splitlines()
    except OSError:
        return False
    names = {normalize(ln.split("#")[0].strip(), ecosystem) for ln in lines}
    return normalize(name, ecosystem) in names - {""}


# ---------- reading dependency files ----------

def parse_requirements(text):
    names = []
    for line in text.splitlines():
        if "ezco:ignore" in line:
            continue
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


def parse_pyproject(text):
    """Dependencies from pyproject.toml: [project] (+ optional groups), PEP 735 [dependency-groups], and Poetry."""
    data = tomllib.loads(text)
    project = data.get("project", {})
    groups = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values(),
              *section(data, "dependency-groups").values()]
    # lists of strings only: `dependencies = "requests"` was looked up letter by letter (r, e, q...)
    specs = [s for group in groups if isinstance(group, list) for s in group if isinstance(s, str)]
    poetry = section(data, "tool", "poetry")
    tables = [section(poetry, "dependencies"), section(poetry, "dev-dependencies"),
              *(section(g, "dependencies") for g in section(poetry, "group").values())]
    # Poetry: name = "^1.0" or a table. Skip python itself and packages from a path, git, URL or private source.
    specs += [name for table in tables for name, spec in table.items() if name.lower() != "python" and not any(
        isinstance(s, dict) and s.keys() & {"path", "git", "url", "file", "source"} for s in (spec if isinstance(spec, list) else [spec]))]
    return parse_requirements("\n".join(specs))  # same "name>=1.0" format as requirements.txt


def section(data, *keys):
    """data[k1][k2]..., or {} when a key is missing or isn't a table."""
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def parse_package_json(text):
    data = json.loads(text)
    # "dependencies": null crashed the commit hook with a traceback
    deps = {k: v for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            if isinstance(data.get(key), dict)
            for k, v in data[key].items()}
    # skip "file:", "link:", "workspace:", "npm:" aliases, git and GitHub ("user/repo") versions
    return [name for name, version in deps.items()
            if isinstance(version, str) and ":" not in version and "/" not in version]


# ---------- talking to the registries ----------

TIMEOUT = 10  # seconds per socket wait (connect, each read); the agent gate lowers it, see gate.GATE_TIMEOUT


def fetch_json(url):
    """Return the parsed JSON, or None if the server says 404 (not found)."""
    request = urllib.request.Request(url, headers={"User-Agent": "ezco"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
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
        # 404 = no record yet: true of every package on its first day, so it means 0, not "unknown"
        downloads = stats["data"]["last_week"] if stats else 0
    except (OSError, KeyError, ValueError, TypeError):  # OSError: URLError and a read timeout (not a URLError)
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
        downloads = stats["downloads"] if stats else 0  # 404 = no record yet, as on PyPI
    except (OSError, KeyError, ValueError, TypeError):
        downloads = None  # e.g. 429: npm rate-limits this API, so a failed fetch stays "unknown"
    return {"created": parse_time(created) if created else None,
            "weekly_downloads": downloads}


# ---------- deciding what is suspicious ----------

def edit_distance(a, b):
    """How many single-letter changes turn a into b (a swap of two neighbours counts as 1)."""
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def lookalike(name, ecosystem):
    """The popular package this name is suspiciously close to, or None.
    Typos are 1-2 letter mistakes; bigger differences are usually a real sibling
    package (mcp-server-git vs mcp-server-fetch), so they don't count."""
    name = normalize(name, ecosystem)
    if name in POPULAR_SET[ecosystem]:
        return None
    candidates = difflib.get_close_matches(name, POPULAR[ecosystem], n=3, cutoff=LOOKALIKE_CUTOFF)
    return next((c for c in candidates if edit_distance(name, c) <= 2), None)


def assess(name, ecosystem, info, now=None):
    """Return a list of (severity, reason). Pure logic, no network, so it is easy to test."""
    near = lookalike(name, ecosystem)
    if info is None:
        reason = f"does not exist on {ecosystem} - possibly invented by an AI"
        return [("BLOCK", reason + (f" (did you mean '{near}'?)" if near else ""))]
    now = now or datetime.now(timezone.utc)
    problems = []
    new = info["created"] and (now - info["created"]).days < NEW_DAYS
    unused = info["weekly_downloads"] is not None and info["weekly_downloads"] < LOW_DOWNLOADS
    if new:
        problems.append(("WARN", f"first published only {(now - info['created']).days} days ago"))
    if unused:
        problems.append(("WARN", f"only {info['weekly_downloads']} downloads last week"))
    if near and (new or unused):
        # a typo of a famous name that almost nobody uses is how typosquatting attacks look
        problems.append(("BLOCK", f"looks like a typo of popular package '{near}' and is barely used - likely typosquat"))
    elif near:
        problems.append(("WARN", f"name is very close to popular package '{near}' - typo?"))
    elif STRICT_NEW and new and unused:
        problems.append(("BLOCK", "brand new and barely used - an AI may have invented this name and someone registered it"))
    elif STRICT_NEW and new and info["weekly_downloads"] is None:  # stats fetch failed: --fail-closed denies this
        problems.append(("WARN", f"{UNCHECKED}: brand new and its download count could not be fetched"))
    return problems


def info_missing_but_private(name, ecosystem, problems):
    """Scoped npm packages (@company/x) are often private, so a 404 is not proof of an AI invention."""
    return ecosystem == "npm" and name.startswith("@") and problems and problems[0][0] == "BLOCK"


def check_one(name, ecosystem):
    """Look up one package and return its findings as dicts."""
    if not VALID_NAME[ecosystem].match(name):
        problems = [("WARN", "not a valid package name")]
    elif normalize(name, ecosystem) in POPULAR_SET[ecosystem] or allowed(name, ecosystem):
        problems = []  # top-5000 or on your allow list: skip the slow lookup
    else:
        try:
            info = (pypi_info if ecosystem == "pypi" else npm_info)(name)
            problems = assess(name, ecosystem, info)
        except Exception as error:  # network or registry trouble must never crash the commit
            problems = [("WARN", f"{UNCHECKED} ({type(error).__name__})")]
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
