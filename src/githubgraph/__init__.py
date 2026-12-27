"""Local SQLite snapshots of GitHub ownership, access and security settings."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from urllib.parse import quote

DEFAULT_DB = "~/.local/share/githubgraph/graph.db"

GRAPHQL_QUERY = """
query($endCursor: String) {
  viewer {
    login
    repositories(first: 100, after: $endCursor, affiliations: [OWNER, COLLABORATOR, ORGANIZATION_MEMBER]) {
      pageInfo { hasNextPage endCursor }
      nodes {
        nameWithOwner
        owner { login }
        isPrivate
        isArchived
        isFork
        viewerPermission
        defaultBranchRef { name }
        branchProtectionRules(first: 1) { totalCount }
        rulesets(first: 1, includeParents: true) { totalCount }
      }
    }
  }
}
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at TEXT NOT NULL,
  viewer TEXT NOT NULL,
  partial INTEGER NOT NULL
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
CREATE INDEX IF NOT EXISTS idx_edges_snap ON edges(snapshot_id, src, rel, dst);
"""


def db_path(arg: str | None) -> Path:
    raw = arg or os.environ.get("GITHUBGRAPH_DB") or DEFAULT_DB
    p = Path(os.path.expanduser(raw))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def connect(path: Path) -> sqlite3.Connection:
    os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))  # new databases are private to the user
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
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
    rc, out, _ = run_gh(["api", endpoint, "--paginate", "--jq", "length"])
    pages = out.splitlines()
    return sum(map(int, pages)) if not rc and pages and all(p.isdigit() for p in pages) else None


def branch_protected(repo: str, branch: str) -> bool | None:
    if not branch:
        return None
    rc, out, _ = run_gh(["api", f"repos/{repo}/branches/{quote(branch, safe='')}", "--jq", ".protected"])
    return None if rc else {"true": True, "false": False}.get(out.strip())


def cmd_scan(args: argparse.Namespace) -> int:
    viewer, repos = fetch_repos_graphql()
    if args.limit < 0:
        raise ValueError("--limit must be non-negative")
    partial = 0 < args.limit < len(repos)
    if partial:
        repos = repos[:args.limit]
    posture = []

    nodes: dict[str, tuple[str, str, dict]] = {}
    edges: list[tuple[str, str, str, dict]] = []
    if viewer:
        nodes[f"account:{viewer}"] = ("account", viewer, {"viewer": True})

    secure_checked = 0
    for r in repos:
        nwo = r["nameWithOwner"]
        owner = (r.get("owner") or {}).get("login") or nwo.split("/")[0]
        is_private = bool(r.get("isPrivate"))
        is_archived = bool(r.get("isArchived"))
        is_fork = bool(r.get("isFork"))
        perm = r.get("viewerPermission") or "UNKNOWN"
        default_branch = ((r.get("defaultBranchRef") or {}).get("name")) or ""
        bp_count = int(((r.get("branchProtectionRules") or {}).get("totalCount")) or 0)
        has_rules = bp_count or (r.get("rulesets") or {}).get("totalCount")
        is_branch_protected = branch_protected(nwo, default_branch) if has_rules else False
        vis = "private" if is_private else "public"

        nodes[f"account:{owner}"] = ("account", owner, {"viewer": owner == viewer})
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

    # Do not hold a SQLite write lock while waiting for GitHub.
    conn = connect(db_path(args.db))
    taken_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = conn.execute("INSERT INTO snapshots (taken_at, viewer, partial) VALUES (?, ?, ?)",
                       (taken_at, viewer, partial))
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
    conn.commit()
    print(f"githubgraph: snapshot #{snap_id} ({taken_at}) — viewer={viewer} repos={len(repos)} nodes={len(nodes)} edges={len(edges)} gh-secure={secure_checked}")
    return 0


def latest_snapshot(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT id, taken_at, viewer FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()


def cmd_audit(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = latest_snapshot(conn)
    if not snap:
        print("githubgraph: no snapshots yet (run: githubgraph scan)", file=sys.stderr)
        return 2
    sid = snap["id"]
    viewer = snap["viewer"]
    findings: list[dict] = []

    rows = conn.execute("""SELECT p.*, e.meta FROM repo_posture p LEFT JOIN edges e
        ON e.snapshot_id = p.snapshot_id AND e.src = ? AND e.rel = 'ACCESSES'
        AND e.dst = 'repo:' || p.repo WHERE p.snapshot_id = ? ORDER BY p.repo""",
        (f"account:{viewer}", sid))
    for row in rows:
        repo = row["repo"]
        owner = repo.split("/")[0]
        if row["visibility"] == "public" and not row["archived"]:
            if row["branch_protected"] is None:
                findings.append({"severity": "warn", "kind": "branch-protection-unknown", "repo": repo})
            elif not row["branch_protected"]:
                findings.append({"severity": "warn", "kind": "public-no-branch-protection", "repo": repo})
            sec = json.loads(row["secure_json"] or "{}")
            for feat, enabled in sorted(sec.items()):
                if not enabled:
                    findings.append({"severity": "warn", "kind": f"gh-secure-missing:{feat}", "repo": repo})
            if row["code_scanning_open"] and row["code_scanning_open"] > 0:
                findings.append({"severity": "warn", "kind": f"code-scanning-open:{row['code_scanning_open']}", "repo": repo})
            if row["dependabot_open"] and row["dependabot_open"] > 0:
                findings.append({"severity": "warn", "kind": f"dependabot-open:{row['dependabot_open']}", "repo": repo})
        if viewer and owner != viewer and not row["archived"]:
            perm = json.loads(row["meta"] or "{}").get("permission", "UNKNOWN")
            if perm in ("ADMIN", "WRITE", "MAINTAIN"):
                findings.append({"severity": "info", "kind": f"third-party-write:{perm.lower()}", "repo": repo})

    if args.json:
        print(json.dumps({"snapshot": sid, "taken_at": snap["taken_at"], "findings": findings}, indent=2))
    else:
        print(f"githubgraph audit: snapshot #{sid} ({snap['taken_at']}) — {len(findings)} finding(s)")
        for f in findings:
            print(f"  [{f['severity']}] {f['kind']}: {f['repo']}")
    return 1 if any(f["severity"] == "warn" for f in findings) else 0


def cmd_lose(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snap = latest_snapshot(conn)
    if not snap:
        print("githubgraph: no snapshots yet", file=sys.stderr)
        return 2
    target = args.account if args.account.startswith("account:") else f"account:{args.account}"
    rows = conn.execute(
        "SELECT rel, dst, meta FROM edges WHERE snapshot_id = ? AND src = ? ORDER BY rel, dst",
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


def cmd_diff(args: argparse.Namespace) -> int:
    conn = connect(db_path(args.db))
    snaps = conn.execute("SELECT id, viewer, partial FROM snapshots ORDER BY id DESC LIMIT 2").fetchall()
    if len(snaps) < 2:
        print("githubgraph diff: need at least 2 snapshots", file=sys.stderr)
        return 2
    if any(s["partial"] for s in snaps) or snaps[0]["viewer"] != snaps[1]["viewer"]:
        raise ValueError("diff requires two complete snapshots from the same account")
    new_id, old_id = snaps[0]["id"], snaps[1]["id"]

    def edges(sid):
        rows = conn.execute("SELECT src, rel, dst, meta FROM edges WHERE snapshot_id = ?", (sid,))
        return {(src, rel, dst, json.loads(meta).get("permission", "")) for src, rel, dst, meta in rows}

    old, new = edges(old_id), edges(new_id)
    added, removed = new - old, old - new
    print(f"githubgraph diff: #{old_id} -> #{new_id} (+{len(added)} / -{len(removed)} edges)")
    for sign, changes in (("-", removed), ("+", added)):
        for src, rel, dst, permission in sorted(changes):
            extra = f" ({permission})" if permission else ""
            print(f"  {sign} {src} -[{rel}]-> {dst}{extra}")
    return int(bool(added or removed))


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
        "third_party": row["repo"].split("/")[0] != snap["viewer"],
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
    p_scan.set_defaults(func=cmd_scan)

    p_audit = sub.add_parser("audit", help="Audit latest snapshot for security/access findings")
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    p_lose = sub.add_parser("lose", help="Show repos owned/accessed by an account")
    p_lose.add_argument("account")
    p_lose.set_defaults(func=cmd_lose)

    p_diff = sub.add_parser("diff", help="Diff edges between the last two snapshots")
    p_diff.set_defaults(func=cmd_diff)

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
