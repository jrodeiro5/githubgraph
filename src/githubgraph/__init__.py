"""Local SQLite snapshots of GitHub access, security settings and repository dependencies."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from itertools import combinations
from pathlib import Path
from urllib.parse import quote, urlsplit

DEFAULT_DB = "~/.local/share/githubgraph/graph.db"

GRAPHQL_QUERY = """
query($endCursor: String) {
  viewer {
    login
    repositories(first: 100, after: $endCursor, affiliations: [OWNER, COLLABORATOR, ORGANIZATION_MEMBER]) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id
        nameWithOwner
        owner { __typename login ... on Organization { viewerCanAdminister } }
        isPrivate
        isArchived
        isFork
        homepageUrl
        viewerPermission
        defaultBranchRef { name }
        branchProtectionRules(first: 1) { totalCount }
        rulesets(first: 1, includeParents: true) { totalCount }
      }
    }
  }
}
"""

# Root files read for dependencies, by the relation they prove.
LINK_FILES = {
    "renovate.json": "renovate", "renovate.json5": "renovate", ".github/renovate.json": "renovate",
    ".github/renovate.json5": "renovate", ".renovaterc": "renovate", ".renovaterc.json": "renovate",
    "action.yml": "action", "action.yaml": "action", ".gitmodules": "submodule", "package.json": "package",
    "pyproject.toml": "package", "requirements.txt": "package", "Cargo.toml": "package", "go.mod": "package",
}
LINKS_QUERY = """
query($ids: [ID!]!) {
  nodes(ids: $ids) {
    ... on Repository {
      id
      %s
      workflows: object(expression: "HEAD:.github/workflows") {
        ... on Tree { entries { name object { ... on Blob { text } } } }
      }
      pullRequests(last: 50) { nodes { author { __typename login } } }
      defaultBranchRef { target { ... on Commit { history(first: 50) { nodes { author { user { login } } } } } } }
    }
  }
}
""" % "\n      ".join(f'f{i}: object(expression: "HEAD:{path}") {{ ... on Blob {{ text }} }}'
                       for i, path in enumerate(LINK_FILES))
REPO = r"([\w-]+/[\w.-]+)"
USES = re.compile(r"^\s*(?:-\s+)?[\"']?uses[\"']?\s*:\s*[\"']?" + REPO, re.M)
PRESET = re.compile(r"[\"'](?:github|local)>" + REPO)
GIT_URL = re.compile(r"github\.com[/:]" + REPO)
NPM_REPO = re.compile(r"^(?:github:)?" + REPO + r"(?:#.*)?$")
GO_MODULE = re.compile(r"^\s*(?:require\s+)?github\.com/" + REPO + r"(?:/\S*)?\s+v(?!.*// indirect)", re.M)

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at TEXT NOT NULL,
  viewer TEXT NOT NULL,
  partial INTEGER NOT NULL,
  filters TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS nodes (
  snapshot_id INTEGER NOT NULL,
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (snapshot_id, id)
);
CREATE TABLE IF NOT EXISTS edges (
  snapshot_id INTEGER NOT NULL,
  src TEXT NOT NULL,
  rel TEXT NOT NULL,
  dst TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS repo_posture (
  snapshot_id INTEGER NOT NULL,
  repo TEXT NOT NULL,
  visibility TEXT NOT NULL,
  archived INTEGER NOT NULL,
  fork INTEGER NOT NULL,
  default_branch TEXT NOT NULL,
  branch_protected INTEGER,
  secure_enabled INTEGER,
  secure_total INTEGER,
  secure_json TEXT NOT NULL DEFAULT '{}',
  code_scanning_open INTEGER,
  dependabot_open INTEGER,
  PRIMARY KEY (snapshot_id, repo)
);
CREATE TABLE IF NOT EXISTS files (
  snapshot_id INTEGER NOT NULL,
  repo TEXT NOT NULL,
  path TEXT NOT NULL,
  sha TEXT NOT NULL,
  PRIMARY KEY (snapshot_id, repo, path)
);
CREATE INDEX IF NOT EXISTS idx_edges_snap ON edges(snapshot_id, src, rel, dst);
"""


def db_path(arg: str | None) -> Path:
    raw = arg or os.environ.get("GITHUBGRAPH_DB") or DEFAULT_DB
    p = Path(os.path.expanduser(raw))
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def connect(path: Path) -> sqlite3.Connection:
    os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))  # new databases are private to the user
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(snapshots)")}
    if "links" not in columns:
        # 1 = every active repository was read for dependencies and people
        conn.execute("ALTER TABLE snapshots ADD COLUMN links INTEGER NOT NULL DEFAULT 0")
    if "filters" not in columns:
        # repositories left out of the scan; older snapshots did not record them
        conn.execute("ALTER TABLE snapshots ADD COLUMN filters TEXT NOT NULL DEFAULT '{}'")
    return conn


def run_gh(args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=120)
    return proc.returncode, proc.stdout, proc.stderr


def fetch_repos_graphql() -> tuple[str, list[dict]]:
    rc, out, _ = run_gh(["api", "graphql", "--paginate", "--slurp", "-f", f"query={GRAPHQL_QUERY}"])
    if rc != 0:
        raise RuntimeError("gh api graphql failed; check gh auth status and repository access")
    pages = json.loads(out)
    if isinstance(pages, dict):
        pages = [pages]
    accounts = set()
    repos = {}
    for page in pages:
        viewer = (page.get("data") or {}).get("viewer") or {}
        nodes = (viewer.get("repositories") or {}).get("nodes")
        if page.get("errors") or not viewer.get("login") or not isinstance(nodes, list):
            raise RuntimeError("Incomplete GitHub response; no snapshot saved")
        accounts.add(viewer["login"])
        for node in nodes:
            if not node or not node.get("nameWithOwner"):
                raise RuntimeError("Missing repository identity; no snapshot saved")
            repos.setdefault(node["nameWithOwner"], node)
    if len(accounts) != 1:
        raise RuntimeError("Expected exactly one GitHub account across pages")
    return accounts.pop(), list(repos.values())


def parse_gh_secure(output: str) -> tuple[int | None, int | None, dict[str, bool]]:
    features: dict[str, bool] = {}
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("✓ "):
            name = s[2:].split("—")[0].strip()
            features[name] = True
        elif s.startswith("✗ "):
            name = s[2:].split("—")[0].strip()
            features[name] = False
    m = re.search(r"(\d+)/(\d+)\s+features enabled", output)
    if m:
        return int(m.group(1)), int(m.group(2)), features
    if features:
        return sum(1 for v in features.values() if v), len(features), features
    return None, None, features


def probe_gh_secure(nwo: str) -> tuple[int | None, int | None, dict[str, bool]]:
    rc, out, _ = run_gh(["secure", "status", "--repo", nwo])
    if rc != 0 and not out.strip():
        return None, None, {}
    return parse_gh_secure(out)


def alert_count(repo: str, kind: str) -> int | None:
    endpoint = f"repos/{repo}/{kind}/alerts?state=open&per_page=100"
    rc, out, _ = run_gh(["api", "--paginate", "--jq", "length", "--", endpoint])
    pages = out.splitlines()
    return sum(map(int, pages)) if not rc and pages and all(p.isdigit() for p in pages) else None


def branch_protected(repo: str, branch: str) -> bool | None:
    if not branch:
        return None
    rc, out, _ = run_gh(["api", "--jq", ".protected", "--", f"repos/{repo}/branches/{quote(branch, safe='')}"])
    return None if rc else {"true": True, "false": False}.get(out.strip())


# App permissions that can change code, CI or repository settings.
CODE_PERMISSIONS = ("actions", "administration", "contents", "secrets", "workflows")
BOILERPLATE = re.compile(r"(^|/)(LICEN[SC]E|COPYING|CODE_OF_CONDUCT)[^/]*$", re.I)


def find_links(path: str, text: str) -> set[str]:
    """Repositories that this file makes its own repository depend on."""
    kind = LINK_FILES.get(path, "workflow")
    if kind in ("workflow", "action"):
        found = USES.findall(text)
    elif kind == "renovate":
        found = PRESET.findall(text)
    elif path == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return set()
        found = []
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            section = data.get(key) if isinstance(data, dict) else None
            for spec in section.values() if isinstance(section, dict) else ():
                match = isinstance(spec, str) and (GIT_URL.search(spec) or NPM_REPO.match(spec))
                if match:
                    found.append(match.group(1))
    elif path == "go.mod":
        found = GO_MODULE.findall(text)
    else:
        # Project metadata also links to GitHub: only count URLs that install something.
        install = r"\burl\s*=" if kind == "submodule" else r"git\+|\bgit\s*="
        found = [m.group(1) for line in text.splitlines()
                 if not line.lstrip().startswith("#") and re.search(install, line)
                 for m in GIT_URL.finditer(line)]
    return {name.removesuffix(".git") for name in found}


def fetch_links(repos: list[dict]) -> dict[str, dict]:
    """Link data by repository ID. Repositories that could not be read are absent."""
    batches = [[arg for r in repos[i:i + 10] for arg in ("-f", f"ids[]={r['id']}")] for i in range(0, len(repos), 10)]
    pages = in_parallel(lambda ids: gh_json(["api", "graphql", "-f", f"query={LINKS_QUERY}", *ids]), batches)
    return {n["id"]: n for page in pages for n in ((page or {}).get("data") or {}).get("nodes") or [] if n and n.get("id")}


def gh_json(args: list[str]):
    """Parsed output, or None. GraphQL can fail in part and still return data."""
    try:
        rc, out, _ = run_gh(args)
        return json.loads(out) if rc == 0 or args[1] == "graphql" else None
    except (ValueError, subprocess.TimeoutExpired):
        return None


def in_parallel(func, items: list) -> list:
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(func, items))


def fetch_files(repo: dict) -> dict[str, str] | None:
    """Git blob SHA by path. Equal SHAs mean equal content, so nothing is downloaded."""
    if not repo.get("defaultBranchRef"):
        return {}  # empty repository
    tree = gh_json(["api", "--", f"repos/{repo['nameWithOwner']}/git/trees/HEAD?recursive=1"])
    if not tree or tree.get("truncated"):
        return None
    return {e["path"]: e["sha"] for e in tree["tree"]
            if e["type"] == "blob" and e["mode"] != "120000" and e.get("size") and not BOILERPLATE.search(e["path"])}


def copied_files(files: dict[str, dict[str, str]]) -> list[tuple[str, str, str]]:
    """Files whose content, or whose path in a shared version, exists in another repository."""
    owners: dict[str, set[str]] = {}
    for repo, paths in files.items():
        for sha in paths.values():
            owners.setdefault(sha, set()).add(repo)
    by_path = Counter((path, sha) for paths in files.values() for path, sha in paths.items())
    families = {path for (path, _), count in by_path.items() if count > 1}
    return [(repo, path, sha) for repo, paths in files.items() for path, sha in paths.items()
            if len(owners[sha]) > 1 or path in families]


def fetch_hooks(repo: dict) -> list[dict] | None:
    if repo.get("viewerPermission") != "ADMIN":
        return None
    hooks = gh_json(["api", "--", f"repos/{repo['nameWithOwner']}/hooks?per_page=100"])
    if hooks is None:
        return None
    # Webhook URLs can carry tokens: keep the host only.
    return [{"host": urlsplit((h.get("config") or {}).get("url") or "").hostname, "active": h.get("active"),
             "status": (h.get("last_response") or {}).get("code")} for h in hooks]


def fetch_apps(org: str) -> list[dict] | None:
    """GitHub Apps installed on an organization. Only its owners can list them."""
    pages = gh_json(["api", "--paginate", "--slurp", "--", f"orgs/{org}/installations?per_page=100"])
    if pages is None:
        return None
    return [{"app": a["app_slug"], "repositories": a["repository_selection"], "permissions": a.get("permissions") or {},
             "suspended": bool(a.get("suspended_at"))} for page in pages for a in page["installations"]]


def describe_app(meta: dict) -> str:
    by_level: dict[str, list[str]] = {}
    for name, level in sorted(meta["permissions"].items()):
        by_level.setdefault(level, []).append(name)
    return "; ".join([f"{meta['repositories']} repositories", *(["suspended"] if meta["suspended"] else []),
                      *(f"{level}: {', '.join(names)}" for level, names in sorted(by_level.items(), reverse=True))])


ORG_RULE_KEYS = (
    "two_factor_requirement_enabled",
    "members_can_delete_repositories",
    "members_can_change_repo_visibility",
)


def fetch_org_rules(org: str) -> dict | None:
    """Organization security rules. Missing values stay None so unknown never counts as safe."""
    data = gh_json(["api", "--", f"orgs/{org}"])
    if not isinstance(data, dict):
        return None
    return {k: data.get(k) for k in ORG_RULE_KEYS}


def fetch_mentions(owners: list[str]) -> list[tuple[str, str, str]] | None:
    """(repository, file, mentioned repository) from GitHub code search."""
    found = set()
    # ceiling: 4 owners, as code search allows 10 requests per minute and 256 characters per query
    owners = owners[:4]
    scope = " ".join(f"user:{o}" for o in owners)
    for owner in owners:
        for page in range(1, 11):
            data = gh_json(["api", "-X", "GET", "search/code", "-H", "Accept: application/vnd.github.text-match+json",
                            "-f", f'q="github.com/{owner}" {scope}', "-F", "per_page=100", "-F", f"page={page}"])
            if data is None:
                return None
            for item in data["items"]:
                text = "\n".join(m.get("fragment") or "" for m in item.get("text_matches") or [])
                for name in re.findall(r"github\.com[/:](" + re.escape(owner) + r"/[\w.-]*\w)", text, re.I):
                    found.add((item["repository"]["full_name"], item["path"], name.removesuffix(".git")))
            if len(data["items"]) < 100:
                break
    return sorted(found)


def resolve_repos(names: list[str]) -> dict[str, dict]:
    """Current name and state of repositories outside the inventory. Unknown ones are absent."""
    found = {}
    for i in range(0, len(names), 50):
        batch = names[i:i + 50]
        fields = " ".join('r%d: repository(owner: "%s", name: "%s") { nameWithOwner isArchived }' % (n, *name.split("/"))
                          for n, name in enumerate(batch))
        page = gh_json(["api", "graphql", "-f", "query={ " + fields + " }"]) or {}
        gone = {e["path"][0] for e in page.get("errors") or [] if e.get("type") == "NOT_FOUND" and e.get("path")}
        for n, name in enumerate(batch):
            node = (page.get("data") or {}).get(f"r{n}")
            if node:
                found[name] = {"name": node["nameWithOwner"], "archived": node["isArchived"]}
            elif f"r{n}" in gone:
                found[name] = {"name": name, "missing": True}
    return found


def owner_of(repo: dict) -> str:
    return (repo.get("owner") or {}).get("login") or repo["nameWithOwner"].split("/")[0]


def scan_filters(args: argparse.Namespace) -> dict:
    """Repositories left out of the scan, recorded with the snapshot so `diff` can refuse mismatches."""
    orgs = {o.strip().lstrip("@").lower() for o in args.exclude_org or []}
    return {"no_private": bool(args.no_private), "exclude_org": sorted(o for o in orgs if o)}


def cmd_scan(args: argparse.Namespace) -> int:
    viewer, repos = fetch_repos_graphql()
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    filters = scan_filters(args)
    kept, left_out = [], set()
    for r in repos:
        if (filters["no_private"] and r.get("isPrivate")) or owner_of(r).lower() in filters["exclude_org"]:
            left_out.add(r["nameWithOwner"].lower())
        else:
            kept.append(r)
    excluded = len(left_out)
    repos = kept
    partial = 0 < args.limit < len(repos)

    def left_out_target(name: str) -> bool:
        """A reference to an excluded repository must not put its name in the database."""
        low = name.lower()
        return low in left_out or low.split("/")[0] in filters["exclude_org"]
    if partial:
        repos = repos[:args.limit]
    posture = []

    nodes: dict[str, tuple[str, str, dict]] = {}
    edges: list[tuple[str, str, str, dict]] = []
    if viewer:
        nodes[f"account:{viewer}"] = ("account", viewer, {"viewer": True})

    def has_rules(r):
        return bool(((r.get("branchProtectionRules") or {}).get("totalCount")) or (r.get("rulesets") or {}).get("totalCount"))

    ruled = [r for r in repos if has_rules(r)]
    protected = dict(zip([r["nameWithOwner"] for r in ruled], in_parallel(
        lambda r: branch_protected(r["nameWithOwner"], (r.get("defaultBranchRef") or {}).get("name") or ""), ruled)))

    secure_checked = 0
    for r in repos:
        nwo = r["nameWithOwner"]
        owner = owner_of(r)
        is_private = bool(r.get("isPrivate"))
        is_archived = bool(r.get("isArchived"))
        is_fork = bool(r.get("isFork"))
        perm = r.get("viewerPermission") or "UNKNOWN"
        default_branch = ((r.get("defaultBranchRef") or {}).get("name")) or ""
        is_branch_protected = protected.get(nwo, False)
        vis = "private" if is_private else "public"

        # own = the viewer, or an organization the viewer administers. Repository permission is
        # not enough: a client can grant ADMIN on a single repository.
        own = owner == viewer or bool((r.get("owner") or {}).get("viewerCanAdminister"))
        nodes[f"account:{owner}"] = ("account", owner, {"viewer": owner == viewer, "own": own})
        nodes[f"repo:{nwo}"] = ("repo", nwo, {"visibility": vis, "archived": is_archived, "fork": is_fork})
        edges.append((f"account:{owner}", "OWNS", f"repo:{nwo}", {}))
        if viewer:
            edges.append((f"account:{viewer}", "ACCESSES", f"repo:{nwo}", {"permission": perm}))

        sec_en = sec_tot = None
        sec_map: dict[str, bool] = {}
        cs_open = dep_open = None
        if args.with_secure and not is_archived and (args.all_secure or not is_private):
            sec_en, sec_tot, sec_map = probe_gh_secure(nwo)
            if is_branch_protected and sec_map.get("Branch Protection") is False:
                sec_map["Branch Protection"] = True
                if sec_en is not None and sec_tot is not None and sec_en < sec_tot:
                    sec_en += 1
            cs_open = alert_count(nwo, "code-scanning")
            dep_open = alert_count(nwo, "dependabot")
            if None in (sec_en, cs_open, dep_open):
                print(f"githubgraph: incomplete security data for {nwo}", file=sys.stderr)
            secure_checked += 1

        posture.append((nwo, vis, is_archived, is_fork, default_branch, is_branch_protected,
                        sec_en, sec_tot, json.dumps(sec_map, sort_keys=True), cs_open, dep_open))

    active = [r for r in repos if not r.get("isArchived") and not r.get("isFork")]
    links = fetch_links(active)
    unread = [r["nameWithOwner"] for r in active if r["id"] not in links]
    if unread:
        print(f"githubgraph: could not read dependencies of {len(unread)} repositories: {', '.join(unread)}", file=sys.stderr)
    names = {r["nameWithOwner"].lower(): r["nameWithOwner"] for r in repos}
    refs = []
    for r in active:
        nwo, data = r["nameWithOwner"], links.get(r["id"]) or {}
        files = [(path, (data.get(f"f{i}") or {}).get("text")) for i, path in enumerate(LINK_FILES)]
        files += [(f".github/workflows/{e['name']}", (e.get("object") or {}).get("text"))
                  for e in (data.get("workflows") or {}).get("entries") or [] if e["name"].endswith((".yml", ".yaml"))]
        for path, text in files:
            for name in sorted(find_links(path, text or "")):
                if left_out_target(name):
                    continue
                refs.append((nwo, "DEPENDS_ON", name, {"kind": LINK_FILES.get(path, "workflow"), "file": path}))
        people = set()
        for pr in (data.get("pullRequests") or {}).get("nodes") or []:
            if pr.get("author"):
                people.add(("OPENS_PRS", pr["author"]["login"], pr["author"].get("__typename") == "Bot"))
        history = ((data.get("defaultBranchRef") or {}).get("target") or {}).get("history") or {}
        for commit in history.get("nodes") or []:
            user = (commit.get("author") or {}).get("user")
            if user:
                login = user["login"]
                people.add(("COMMITS", login.removesuffix("[bot]"), login.endswith("[bot]")))
        for rel, login, bot in sorted(people):
            nodes.setdefault(f"account:{login}", ("account", login, {}))
            if bot:
                nodes[f"account:{login}"][2]["bot"] = True
            edges.append((f"account:{login}", rel, f"repo:{nwo}", {}))

    owners = Counter([viewer] + [r["nameWithOwner"].split("/")[0] for r in active])
    mentions = fetch_mentions(sorted(owners, key=lambda o: (o != viewer, -owners[o])))
    if mentions is None:
        print("githubgraph: code search failed; mentions of other repositories not recorded", file=sys.stderr)
    scanned = {r["nameWithOwner"] for r in active}
    refs += [(repo, "MENTIONS", name, {"file": path}) for repo, path, name in mentions or []
             if repo in scanned and not left_out_target(name)]
    known = resolve_repos(sorted({name.lower() for _, _, name, _ in refs} - names.keys()))
    for repo, rel, name, meta in refs:
        state = known.get(name.lower(), {})
        current = names.get(name.lower()) or state.get("name", name)
        if current.lower() != name.lower():
            meta["as"] = name  # renamed or transferred
        target = names.setdefault(current.lower(), name if state.get("missing") else current)
        if target != repo or "as" in meta:
            nodes.setdefault(f"repo:{target}", ("external", target, {k: v for k, v in state.items() if k != "name"}))
            edges.append((f"repo:{repo}", rel, f"repo:{target}", meta))

    files = {}
    for r, paths, hooks in zip(active, in_parallel(fetch_files, active), in_parallel(fetch_hooks, active)):
        nwo = r["nameWithOwner"]
        read = nodes[f"repo:{nwo}"][2]["read"] = []
        if paths is not None:
            files[nwo] = paths
            read.append("files")
        if hooks is not None:
            read.append("webhooks")
        home = urlsplit(r.get("homepageUrl") or "").hostname
        for rel, host, meta in [("HOMEPAGE", home, {})] + [("NOTIFIES", h.pop("host"), h) for h in hooks or []]:
            if host:
                nodes[f"host:{host}"] = ("host", host, {})
                edges.append((f"repo:{nwo}", rel, f"host:{host}", meta))
    copied = copied_files(files)

    # An organization without repositories can still have apps or weak settings.
    member_of = gh_json(["api", "--paginate", "--slurp", "--", "user/orgs?per_page=100"])
    if member_of is None:
        print("githubgraph: could not list your organizations; apps and org rules read only where a scanned repository exists", file=sys.stderr)
    orgs = {owner_of(r) for r in repos if (r.get("owner") or {}).get("__typename") == "Organization"}
    orgs |= {o["login"] for page in member_of or [] for o in page}
    orgs = sorted(o for o in orgs if o.lower() not in filters["exclude_org"])
    unlisted, unreadable_orgs = [], []
    for org, apps, rules in zip(orgs, in_parallel(fetch_apps, orgs), in_parallel(fetch_org_rules, orgs)):
        meta = nodes.setdefault(f"account:{org}", ("account", org, {}))[2]
        meta["org"] = True
        read = meta.setdefault("read", [])
        if apps is None:
            unlisted.append(org)
        else:
            read.append("apps")
        if rules is None:
            unreadable_orgs.append(org)
        else:
            meta["rules"] = rules
            read.append("rules")
        for app in apps or []:
            slug = app.pop("app")
            nodes[f"app:{slug}"] = ("app", slug, {})
            edges.append((f"app:{slug}", "INSTALLED_ON", f"account:{org}", app))
    if unlisted:
        print(f"githubgraph: could not list the apps of {len(unlisted)} organizations: {', '.join(unlisted)}", file=sys.stderr)
    if unreadable_orgs:
        print(f"githubgraph: could not read rules for {len(unreadable_orgs)} organizations: {', '.join(unreadable_orgs)}", file=sys.stderr)

    # Do not hold a SQLite write lock while waiting for GitHub.
    conn = connect(db_path(args.db))
    taken_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = conn.execute("INSERT INTO snapshots (taken_at, viewer, partial, links, filters) VALUES (?, ?, ?, ?, ?)",
                       (taken_at, viewer, partial, not unread, json.dumps(filters, sort_keys=True)))
    snap_id = cur.lastrowid
    conn.executemany("INSERT INTO repo_posture VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     ((snap_id, *row) for row in posture))

    conn.executemany(
        "INSERT OR REPLACE INTO nodes (snapshot_id, id, kind, label, meta) VALUES (?, ?, ?, ?, ?)",
        [(snap_id, nid, kind, label, json.dumps(meta, sort_keys=True)) for nid, (kind, label, meta) in nodes.items()],
    )
    conn.executemany(
        "INSERT INTO edges (snapshot_id, src, rel, dst, meta) VALUES (?, ?, ?, ?, ?)",
        [(snap_id, src, rel, dst, json.dumps(meta, sort_keys=True)) for src, rel, dst, meta in edges],
    )
    conn.executemany("INSERT INTO files VALUES (?, ?, ?, ?)", ((snap_id, *row) for row in copied))
    conn.commit()
    skipped = f" excluded={excluded}" if excluded else ""
    print(f"githubgraph: snapshot #{snap_id} ({taken_at}) — viewer={viewer} repos={len(repos)}{skipped} nodes={len(nodes)} edges={len(edges)} gh-secure={secure_checked}")
    return 0


def latest_snapshot(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT id, taken_at, viewer, links, filters FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()


def cmd_audit(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = latest_snapshot(conn)
    if not snap:
        print("githubgraph: no snapshots yet (run: githubgraph scan)", file=sys.stderr)
        return 2
    sid = snap["id"]
    viewer = snap["viewer"]
    own = own_accounts(conn, snap)
    findings: list[dict] = []

    rows = conn.execute("""SELECT p.*, e.meta FROM repo_posture p LEFT JOIN edges e
        ON e.snapshot_id = p.snapshot_id AND e.src = ? AND e.rel = 'ACCESSES'
        AND e.dst = 'repo:' || p.repo WHERE p.snapshot_id = ? ORDER BY p.repo""",
        (f"account:{viewer}", sid))
    unchecked_secure = 0
    for row in rows:
        repo = row["repo"]
        owner = repo.split("/")[0]
        if row["visibility"] == "public" and not row["archived"]:
            if row["branch_protected"] is None:
                findings.append({"severity": "warn", "kind": "branch-protection-unknown", "repo": repo})
            elif not row["branch_protected"]:
                findings.append({"severity": "warn", "kind": "public-no-branch-protection", "repo": repo})
            if row["secure_total"] is None and row["code_scanning_open"] is None and row["dependabot_open"] is None:
                unchecked_secure += 1
            sec = json.loads(row["secure_json"] or "{}")
            for feat, enabled in sorted(sec.items()):
                if not enabled:
                    findings.append({"severity": "warn", "kind": f"gh-secure-missing:{feat}", "repo": repo})
            if row["code_scanning_open"] and row["code_scanning_open"] > 0:
                findings.append({"severity": "warn", "kind": f"code-scanning-open:{row['code_scanning_open']}", "repo": repo})
            if row["dependabot_open"] and row["dependabot_open"] > 0:
                findings.append({"severity": "warn", "kind": f"dependabot-open:{row['dependabot_open']}", "repo": repo})
        if viewer and owner not in own and not row["archived"]:
            perm = json.loads(row["meta"] or "{}").get("permission", "UNKNOWN")
            if perm in ("ADMIN", "WRITE", "MAINTAIN"):
                findings.append({"severity": "info", "kind": f"third-party-write:{perm.lower()}", "repo": repo})

    if unchecked_secure:
        findings.append({"severity": "warn", "kind": "security-not-scanned", "repos": unchecked_secure})

    org_checks = (
        ("two_factor_requirement_enabled", False, "org-no-2fa-required", "org-2fa-unknown"),
        ("members_can_delete_repositories", True, "org-members-can-delete-repos", "org-delete-repos-unknown"),
        ("members_can_change_repo_visibility", True, "org-members-can-change-visibility", "org-change-visibility-unknown"),
    )
    for org, meta in conn.execute("SELECT label, meta FROM nodes WHERE snapshot_id = ? AND kind = 'account' ORDER BY label", (sid,)):
        meta = json.loads(meta)
        if not meta.get("org"):
            continue
        read = meta.get("read", ())
        if "apps" not in read:
            findings.append({"severity": "info", "kind": "apps-unknown", "org": org})
        rules = meta.get("rules")
        if "rules" not in read or not isinstance(rules, dict):
            findings.append({"severity": "info", "kind": "org-rules-unknown", "org": org})
        else:
            for key, bad_value, warn_kind, unknown_kind in org_checks:
                val = rules.get(key)
                if val is None:
                    findings.append({"severity": "info", "kind": unknown_kind, "org": org})
                elif val is bad_value:
                    findings.append({"severity": "warn", "kind": warn_kind, "org": org})
    for src, dst, meta in conn.execute("SELECT src, dst, meta FROM edges WHERE snapshot_id = ? AND rel = 'INSTALLED_ON'"
                                       " ORDER BY dst, src", (sid,)):
        meta = json.loads(meta)
        writes = [p for p in CODE_PERMISSIONS if meta["permissions"].get(p) == "write"]
        if writes and meta["repositories"] == "all" and not meta["suspended"]:
            findings.append({"severity": "info", "kind": f"app-write-all-repos:{','.join(writes)}",
                             "org": dst.removeprefix("account:"), "app": src.removeprefix("app:")})

    if args.json:
        print(json.dumps({"snapshot": sid, "taken_at": snap["taken_at"], "findings": findings}, indent=2))
    else:
        print(f"githubgraph audit: snapshot #{sid} ({snap['taken_at']}) — {len(findings)} finding(s)")
        for f in findings:
            if "repo" in f or "org" in f:
                print(f"  [{f['severity']}] {f['kind']}: {f.get('repo') or ' on '.join(f[k] for k in ('app', 'org') if k in f)}")
            else:
                print(f"  [{f['severity']}] {f['kind']}: {f['repos']} active public repo(s) (run: githubgraph scan --with-secure)")
    return 1 if any(f["severity"] == "warn" for f in findings) else 0


def cmd_lose(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = latest_snapshot(conn)
    if not snap:
        print("githubgraph: no snapshots yet", file=sys.stderr)
        return 2
    target = args.account if args.account.startswith("account:") else f"account:{args.account}"
    rows = conn.execute(
        "SELECT rel, dst, meta FROM edges WHERE snapshot_id = ? AND src = ?"
        " AND rel IN ('OWNS', 'ACCESSES') ORDER BY rel, dst",
        (snap["id"], target),
    ).fetchall()
    if not rows:
        print(f"githubgraph lose: no edges for {target} in snapshot #{snap['id']}")
        return 0
    print(f"githubgraph lose {target} (snapshot #{snap['id']}): {len(rows)} edge(s)")
    for r in rows:
        meta = json.loads(r["meta"] or "{}")
        extra = f" ({meta['permission']})" if "permission" in meta else ""
        print(f"  {r['rel']} -> {r['dst']}{extra}")
    return 0


def recorded_filters(snap: sqlite3.Row) -> dict:
    """Filters a snapshot was taken with. Snapshots from before they were recorded excluded nothing."""
    data = json.loads(snap["filters"] or "{}")
    return {"no_private": bool(data.get("no_private")), "exclude_org": sorted(data.get("exclude_org") or [])}


def cmd_diff(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snaps = conn.execute("SELECT id, viewer, partial, links, filters FROM snapshots ORDER BY id DESC LIMIT 2").fetchall()
    if len(snaps) < 2:
        print("githubgraph diff: need at least 2 snapshots", file=sys.stderr)
        return 2
    if any(s["partial"] for s in snaps) or snaps[0]["viewer"] != snaps[1]["viewer"]:
        raise ValueError("diff requires two complete snapshots from the same account")
    if recorded_filters(snaps[0]) != recorded_filters(snaps[1]):
        raise ValueError("diff requires the same --exclude-org/--no-private filters in both snapshots")
    new_id, old_id = snaps[0]["id"], snaps[1]["id"]

    def readable(sid, kind, what):
        rows = conn.execute("SELECT id, meta FROM nodes WHERE snapshot_id = ? AND kind = ?", (sid, kind))
        return {nid for nid, meta in rows if what in json.loads(meta).get("read", ())}

    webhooks = readable(old_id, "repo", "webhooks") & readable(new_id, "repo", "webhooks")
    listed = readable(old_id, "account", "apps") & readable(new_id, "account", "apps")

    def edges(sid):
        rows = conn.execute("SELECT src, rel, dst, meta FROM edges WHERE snapshot_id = ?", (sid,))
        found = set()
        for src, rel, dst, meta in rows:
            if rel in ("MENTIONS", "HOMEPAGE") or rel == "NOTIFIES" and src not in webhooks:
                continue
            if rel == "INSTALLED_ON":
                if dst in listed:
                    found.add((src, rel, dst, describe_app(json.loads(meta))))
                continue
            if snaps[0]["links"] and snaps[1]["links"] or rel in ("OWNS", "ACCESSES"):
                meta = json.loads(meta)
                found.add((src, rel, dst, meta.get("permission") or meta.get("file", "")))
        return found

    if not (snaps[0]["links"] and snaps[1]["links"]):
        print("githubgraph diff: dependencies and people not compared; both snapshots need complete data", file=sys.stderr)
    old, new = edges(old_id), edges(new_id)
    # People come from a window of recent activity: leaving it is not a change.
    added = new - old
    removed = {e for e in old - new if e[1] not in ("COMMITS", "OPENS_PRS")}
    print(f"githubgraph diff: #{old_id} -> #{new_id} (+{len(added)} / -{len(removed)} edges)")
    for sign, changes in (("-", removed), ("+", added)):
        for src, rel, dst, permission in sorted(changes):
            extra = f" ({permission})" if permission else ""
            print(f"  {sign} {src} -[{rel}]-> {dst}{extra}")
    return int(bool(added or removed))


def linked_snapshot(conn: sqlite3.Connection) -> sqlite3.Row:
    snap = latest_snapshot(conn)
    if not snap:
        raise ValueError("no snapshots yet (run: githubgraph scan)")
    if not snap["links"]:
        print(f"githubgraph: snapshot #{snap['id']} has no complete dependency data; results may be missing", file=sys.stderr)
    return snap


def cmd_impact(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    node = conn.execute("SELECT label FROM nodes WHERE snapshot_id = ? AND id = ? COLLATE NOCASE",
                        (snap["id"], f"repo:{args.repo}")).fetchone()
    if not node:
        print(f"githubgraph: not in snapshot #{snap['id']}: {args.repo}", file=sys.stderr)
        return 1
    users: dict[str, dict[str, list[str]]] = {}
    for src, dst, meta in conn.execute(
            "SELECT src, dst, meta FROM edges WHERE snapshot_id = ? AND rel = 'DEPENDS_ON' ORDER BY src, meta", (snap["id"],)):
        users.setdefault(dst[5:], {}).setdefault(src[5:], []).append(json.loads(meta)["file"])
    seen, level, found = {node["label"]}, [node["label"]], []
    while level:
        reached = []
        for target in level:
            for repo, files in users.get(target, {}).items():
                if repo not in seen:
                    seen.add(repo)
                    reached.append(repo)
                    found.append({"repo": repo, "through": target, "direct": target == node["label"], "files": files})
        level = reached
    if args.json:
        print(json.dumps({"snapshot": snap["id"], "taken_at": snap["taken_at"], "complete": bool(snap["links"]),
                          "repo": node["label"], "affected": found}, indent=2))
        return 0
    direct = sum(f["direct"] for f in found)
    print(f"githubgraph impact {node['label']} (snapshot #{snap['id']}): {direct} direct, {len(found) - direct} indirect")
    for f in found:
        print(f"  {f['repo']} ({', '.join(f['files'])})" + ("" if f["direct"] else f" through {f['through']}"))
    return 0


def warn_unread(conn: sqlite3.Connection, snap: sqlite3.Row, what: str) -> None:
    rows = conn.execute("""SELECT n.label, n.meta FROM nodes n JOIN repo_posture p ON p.snapshot_id = n.snapshot_id
        AND p.repo = n.label WHERE n.snapshot_id = ? AND NOT p.archived AND NOT p.fork ORDER BY 1""", (snap["id"],))
    unread = [label for label, meta in rows if what not in json.loads(meta).get("read", ())]
    if unread:
        print(f"githubgraph: {what} not read in {len(unread)} repositories: {short(unread)}", file=sys.stderr)


def short(names, limit: int = 5) -> str:
    names = sorted(names)
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def cmd_copies(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    warn_unread(conn, snap, "files")
    by_sha: dict[str, set[str]] = {}
    by_path: dict[str, dict[str, set[str]]] = {}
    rows = conn.execute("SELECT repo, path, sha FROM files WHERE snapshot_id = ? ORDER BY path, repo", (snap["id"],)).fetchall()
    for repo, path, sha in rows:
        by_sha.setdefault(sha, set()).add(repo)
        by_path.setdefault(path, {}).setdefault(sha, set()).add(repo)
    if args.repo:
        repo = conn.execute("SELECT repo FROM repo_posture WHERE snapshot_id = ? AND repo = ? COLLATE NOCASE",
                            (snap["id"], args.repo)).fetchone()
        if not repo:
            print(f"githubgraph: repo not in snapshot #{snap['id']}: {args.repo}", file=sys.stderr)
            return 1
        repo = repo[0]
        print(f"githubgraph copies {repo} (snapshot #{snap['id']})")
        for path, sha in ((r["path"], r["sha"]) for r in rows if r["repo"] == repo):
            same = by_sha[sha] - {repo}
            other = set().union(*by_path[path].values()) - same - {repo}
            parts = [f"same in {short(same)}"] if same else []
            parts += [f"different in {short(other)}"] if other else []
            print(f"  {path}: {'; '.join(parts)}")
        return 0
    pairs = Counter(pair for repos in by_sha.values() for pair in combinations(sorted(repos), 2))
    print(f"githubgraph copies (snapshot #{snap['id']})\nRepositories sharing most identical files")
    for (a, b), count in sorted(pairs.items(), key=lambda p: (-p[1], p[0]))[:15]:
        print(f"  {count} {a} = {b}")
    print("Shared files with several versions")
    drift = [(sum(map(len, v.values())), len(v), max(map(len, v.values())), path) for path, v in by_path.items() if len(v) > 1]
    for total, versions, common, path in sorted(drift, key=lambda d: (-d[0], d[3]))[:15]:
        print(f"  {path}: {total} repositories, {versions} versions, the most common in {common}")
    return 0


def cmd_hosts(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    warn_unread(conn, snap, "webhooks")
    hosts: dict[str, dict[str, set[str]]] = {}
    for src, rel, dst, meta in conn.execute("SELECT src, rel, dst, meta FROM edges WHERE snapshot_id = ?"
                                            " AND rel IN ('NOTIFIES', 'HOMEPAGE')", (snap["id"],)):
        name, meta = src[5:], json.loads(meta)
        if rel == "NOTIFIES":
            status = meta["status"]
            note = "inactive" if not meta["active"] else "never delivered" if not status else f"last delivery {status}"
            name += "" if note.startswith("last delivery 2") else f" ({note})"
        hosts.setdefault(dst[5:], {}).setdefault(rel, set()).add(name)
    print(f"githubgraph hosts (snapshot #{snap['id']}): {len(hosts)}")
    for host, rels in sorted(hosts.items(), key=lambda h: (-sum(map(len, h[1].values())), h[0])):
        print(f"  {host}")
        for rel, title in (("NOTIFIES", "webhooks from"), ("HOMEPAGE", "homepage of")):
            if rel in rels:
                print(f"    {title} {short(rels[rel], 10)}")
    return 0


def cmd_stale(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    found: dict[tuple[str, str], set[str]] = {}
    for src, rel, target, meta, state in conn.execute("""SELECT e.src, e.rel, n.label, e.meta, n.meta FROM edges e JOIN nodes n
            ON n.snapshot_id = e.snapshot_id AND n.id = e.dst
            WHERE e.snapshot_id = ? AND e.rel IN ('DEPENDS_ON', 'MENTIONS')""", (snap["id"],)):
        meta, state = json.loads(meta), json.loads(state)
        why = [f"now {target}"] if "as" in meta else []
        why += [word for key, word in (("archived", "archived"), ("missing", "not found or not visible")) if state.get(key)]
        if why:
            uses = "used by" if rel == "DEPENDS_ON" else "mentioned in"
            found.setdefault((f"{meta.get('as', target)}: {', '.join(why)}", uses), set()).add(f"{src[5:]}/{meta['file']}")
    print(f"githubgraph stale (snapshot #{snap['id']}): {len({title for title, _ in found})} outdated references")
    for (title, uses), places in sorted(found.items(), key=lambda f: (f[0][1] != "used by", f[0][0])):
        print(f"  {title}; {uses} {short(places)}")
    return int(bool(found))


def cmd_people(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    rows = conn.execute("""SELECT n.label, n.meta, SUM(e.rel = 'COMMITS') AS commits, SUM(e.rel = 'OPENS_PRS') AS prs,
        GROUP_CONCAT(DISTINCT SUBSTR(e.dst, 6)) AS repos FROM edges e JOIN nodes n
        ON n.snapshot_id = e.snapshot_id AND n.id = e.src WHERE e.snapshot_id = ? AND e.rel IN ('COMMITS', 'OPENS_PRS')
        GROUP BY n.id ORDER BY COUNT(DISTINCT e.dst) DESC, n.label""", (snap["id"],)).fetchall()
    print(f"githubgraph people (snapshot #{snap['id']}): last 50 commits and pull requests of each repository")
    for title, bots in (("People", False), ("Bots", True)):
        print(title)
        for r in rows:
            if bool(json.loads(r["meta"]).get("bot")) == bots:
                print(f"  {r['label']}: commits in {r['commits']}, pull requests in {r['prs']} ({short(r['repos'].split(','))})")
    return 0


def cmd_map(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = linked_snapshot(conn)
    rows = conn.execute("""SELECT DISTINCT SUBSTR(e.src, 6), SUBSTR(e.dst, 6), json_extract(e.meta, '$.kind')
        FROM edges e JOIN nodes n ON n.snapshot_id = e.snapshot_id AND n.id = e.dst
        WHERE e.snapshot_id = ? AND e.rel = 'DEPENDS_ON' AND (n.kind = 'repo' OR ?) ORDER BY 2, 1, 3""",
        (snap["id"], args.external)).fetchall()
    ids: dict[str, str] = {}
    print("graph LR")
    for src, dst, kind in rows:
        for name in (src, dst):
            if name not in ids:
                ids[name] = f"r{len(ids)}"
                print(f'  {ids[name]}["{name}"]')
        print(f"  {ids[src]} -->|{kind}| {ids[dst]}")
    private = {r[0] for r in conn.execute(
        "SELECT repo FROM repo_posture WHERE snapshot_id = ? AND visibility = 'private'", (snap["id"],))}
    if private & ids.keys():
        print(f"githubgraph map: names {len(private & ids.keys())} private repositories; check before sharing", file=sys.stderr)
    return 0


def own_accounts(conn: sqlite3.Connection, snap: sqlite3.Row) -> set[str]:
    """The viewer plus the organizations they administer; older snapshots only know the viewer."""
    rows = conn.execute("SELECT label, meta FROM nodes WHERE snapshot_id = ? AND kind = 'account'", (snap["id"],))
    return {snap["viewer"]} | {r["label"] for r in rows if json.loads(r["meta"] or "{}").get("own")}


def cmd_posture(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = latest_snapshot(conn)
    if not snap:
        print("githubgraph: no snapshots yet", file=sys.stderr)
        return 2
    row = conn.execute(
        "SELECT * FROM repo_posture WHERE snapshot_id = ? AND repo = ?",
        (snap["id"], args.repo),
    ).fetchone()
    if not row:
        print(f"githubgraph: repo not in snapshot #{snap['id']}: {args.repo}", file=sys.stderr)
        return 1
    data = {
        "snapshot": snap["id"],
        "taken_at": snap["taken_at"],
        "repo": row["repo"],
        "owner": row["repo"].split("/")[0],
        "third_party": row["repo"].split("/")[0] not in own_accounts(conn, snap),
        "visibility": row["visibility"],
        "archived": bool(row["archived"]),
        "fork": bool(row["fork"]),
        "default_branch": row["default_branch"],
        "branch_protected": None if row["branch_protected"] is None else bool(row["branch_protected"]),
        "secure_enabled": row["secure_enabled"],
        "secure_total": row["secure_total"],
        "secure": json.loads(row["secure_json"] or "{}"),
        "code_scanning_open": row["code_scanning_open"],
        "dependabot_open": row["dependabot_open"],
    }
    if args.json:
        print(json.dumps(data))
    else:
        sec_str = f"{data['secure_enabled']}/{data['secure_total']}" if data["secure_total"] is not None else "n/a"
        print(f"{data['repo']}: visibility={data['visibility']} third_party={data['third_party']} branch_protected={data['branch_protected']} gh_secure={sec_str}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="githubgraph")
    ap.add_argument("--version", action="version", version=f"%(prog)s {version('githubgraph')}")
    ap.add_argument("--db", help=f"SQLite path (default: {DEFAULT_DB})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Harvest GitHub repos/access into local SQLite snapshot")
    p_scan.add_argument("--with-secure", action="store_true", help="Run `gh secure status` on active public repos")
    p_scan.add_argument("--all-secure", action="store_true", help="Include private repos when --with-secure is set")
    p_scan.add_argument("--limit", type=int, default=0, help="Limit repos scanned (0 = all)")
    p_scan.add_argument("--exclude-org", action="append", default=[], metavar="ORG",
                        help="Skip repositories owned by this organization or user (repeatable)")
    p_scan.add_argument("--no-private", action="store_true", help="Skip private repositories")
    p_scan.set_defaults(func=cmd_scan)

    p_audit = sub.add_parser("audit", help="Audit latest snapshot for security/access findings")
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    p_lose = sub.add_parser("lose", help="Show repos owned/accessed by an account")
    p_lose.add_argument("account")
    p_lose.set_defaults(func=cmd_lose)

    p_diff = sub.add_parser("diff", help="Diff edges between the last two snapshots")
    p_diff.set_defaults(func=cmd_diff)

    p_impact = sub.add_parser("impact", help="Repos affected if this repo or Action changes")
    p_impact.add_argument("repo", metavar="OWNER/REPO")
    p_impact.add_argument("--json", action="store_true")
    p_impact.set_defaults(func=cmd_impact)

    p_copies = sub.add_parser("copies", help="Identical files across repos, and copies that differ")
    p_copies.add_argument("repo", nargs="?", metavar="OWNER/REPO")
    p_copies.set_defaults(func=cmd_copies)

    p_hosts = sub.add_parser("hosts", help="Servers that repos send webhooks to or name as homepage")
    p_hosts.set_defaults(func=cmd_hosts)

    p_stale = sub.add_parser("stale", help="References to archived, renamed or missing repos")
    p_stale.set_defaults(func=cmd_stale)

    p_people = sub.add_parser("people", help="Who commits and opens pull requests in which repos")
    p_people.set_defaults(func=cmd_people)

    p_map = sub.add_parser("map", help="Dependency graph between repos as Mermaid")
    p_map.add_argument("--external", action="store_true", help="Include repos outside the inventory, such as Actions")
    p_map.set_defaults(func=cmd_map)

    p_pos = sub.add_parser("posture", help="Fast local posture lookup for a single owner/repo")
    p_pos.add_argument("repo")
    p_pos.add_argument("--json", action="store_true")
    p_pos.set_defaults(func=cmd_posture)

    args = ap.parse_args()
    try:
        return args.func(args)
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        ap.error(str(exc))
    except subprocess.TimeoutExpired:
        ap.error("gh timed out")


if __name__ == "__main__":
    raise SystemExit(main())
