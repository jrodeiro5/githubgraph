<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/jrodeiro5/githubgraph/main/assets/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/jrodeiro5/githubgraph/main/assets/logo-light.svg" alt="GitHubGraph" height="110">
  </picture>
</p>

<p align="center">
  <a href="https://pypi.org/project/githubgraph/"><img src="https://img.shields.io/pypi/v/githubgraph?color=1a7f37" alt="PyPI version"></a>
  <a href="https://github.com/jrodeiro5/githubgraph/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/jrodeiro5/githubgraph/ci.yml?color=1b2540&label=CI" alt="CI"></a>
  <a href="https://github.com/jrodeiro5/githubgraph/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-1b2540" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-1b2540" alt="Python 3.10+">
</p>

GitHub dependency graph, permissions and access audit, from the terminal.

GitHubGraph builds a local dependency graph of the repositories your GitHub account can see, then answers offline: which repositories break if I change this one? Who works on them? Which permissions changed since yesterday? It does not enumerate every collaborator or modify repository settings.

```console
$ githubgraph impact team/ci-workflows
githubgraph impact team/ci-workflows (snapshot #3): 2 direct, 1 indirect
  team/api (.github/workflows/ci.yml)
  team/ui-kit (.github/workflows/ci.yml, .github/workflows/release.yml)
  team/web (package.json) through team/ui-kit

$ githubgraph diff
githubgraph diff: #2 -> #3 (+1 / -1 edges)
  - account:reader -[ACCESSES]-> repo:team/project (WRITE)
  + account:reader -[ACCESSES]-> repo:team/project (READ)
```

**Unofficial.** Not affiliated with or endorsed by GitHub.

## Install

Python 3.10+ and [GitHub CLI](https://cli.github.com/) are required for scans. No Python runtime dependencies.

```sh
uv tool install githubgraph   # or: pipx install githubgraph / pip install githubgraph
gh auth status
```

## How it differs

- `gh api`: same data, but you write the pagination, the reference parsing and the snapshot diff yourself.
- SBOM tools (Syft, cdxgen): they inventory what a repository depends on; GitHubGraph follows references between repositories and records access.

## For agents

```yaml
name: githubgraph
kind: cli
does: local graph of GitHub repositories, cross-repo references and account access; answers impact, diff and audit queries offline
install: uv tool install githubgraph
requires: Python >=3.10; `scan` also needs GitHub CLI authenticated (gh auth login)
network: only `scan`; every other command reads the local SQLite file
commands: scan, impact, copies, hosts, stale, people, map, audit, lose, diff, posture
json: impact, audit, posture accept --json
exit_codes: 0 ok, 1 findings, changes or repo not in snapshot, 2 invalid input, missing snapshots or runtime error
```

## Use

| Command | Answers |
|---|---|
| `githubgraph scan` | Takes a snapshot of repositories and access |
| `githubgraph impact OWNER/REPO [--json]` | What is affected if this repository or Action changes? |
| `githubgraph copies [OWNER/REPO]` | Which files are identical in several repositories, and which copies differ? |
| `githubgraph hosts` | Which servers receive webhooks, and from which repositories? |
| `githubgraph stale` | Which references point to archived, renamed or missing repositories? |
| `githubgraph people` | Who commits and opens pull requests where? Bots apart |
| `githubgraph map [--external]` | How do repositories depend on each other? Prints [Mermaid](https://mermaid.js.org/) |
| `githubgraph audit [--json]` | What needs attention in the latest snapshot? |
| `githubgraph lose OWNER` | Which recorded access involves this account? |
| `githubgraph diff` | What changed between the last two snapshots? |
| `githubgraph posture OWNER/REPO [--json]` | How is this one repository set up? |

### Dependencies and people

`impact` follows references to other GitHub repositories, with the file that proves each one:

- `uses:` in workflows and in a root `action.yml`
- Renovate presets (`github>owner/repo`, `local>owner/repo`)
- Git dependencies in the root `package.json`, `pyproject.toml`, `requirements.txt` and `Cargo.toml`
- direct requirements in the root `go.mod`, and Git submodules

It does not see packages installed from a registry by name, manifests in subfolders, or repositories that only talk through an API. No result means no reference was found, not that a change is safe.

`people` covers the last 50 default-branch commits and the last 50 pull requests of each repository. Commits without a linked GitHub account are skipped. Sharing a person is not a dependency, so people never count in `impact`. A few automations use ordinary accounts and appear as people.

`copies` compares Git content hashes, so no file is downloaded. It covers whole repositories, except symlinks, empty files and license texts. The same content does not show who copied whom, and a different copy may be deliberate. Only files with a copy elsewhere, or another version of one, are stored.

`hosts` lists webhook servers and homepages. Webhooks need admin access to the repository. Only the host is stored, because webhook URLs can carry tokens.

`stale` checks every dependency, plus the GitHub links that code search finds in your files. Code search does not index everything and covers up to four owners. "Not found" can also mean that your account cannot see the repository.

Archived repositories and forks are not read for any of these. The scan makes about two extra requests per repository. `map` prints private repository names: check before sharing it.

### Access and security

`lose` lists recorded ownership and access edges, not a prediction of access inherited through teams. `diff` compares the last two complete, same-account snapshots, including permission, dependency and people changes. It also reports webhook changes, and GitHub Apps added to an organization, removed from it or given other permissions. It reports new people, but not people who drop out of the recent activity window. It refuses to compare if either of the last two is partial. `scan --limit N` limits records and follow-up checks, not the initial paginated inventory.

`scan` lists the GitHub Apps installed on your organizations and on those that own a scanned repository, with their permissions and whether they reach all repositories or only selected ones. GitHub shows this to organization owners only; for other organizations `audit` reports `apps-unknown`. `audit` also names the apps that can change code, workflows, Actions, secrets or settings in all repositories. Apps and OAuth access on your personal account are not covered, because the GitHub CLI token cannot list them: review them in [your settings](https://github.com/settings/installations).

Use `--no-private` or `--exclude-org ORG` (repeatable) to keep repositories out of a scan; see [What it stores](#what-it-stores).

Use `scan --with-secure` with [gh-secure](https://github.com/GitHubSecurityLab/gh-secure) for security settings and open Code Scanning and Dependabot counts on active public repositories. Add `--all-secure` to include private ones. Access restrictions can leave fields unknown (`null`), not zero. A clean audit does not certify coverage. GitHub's protected flag covers the default branch, not every branch or every policy.

Only `scan` uses the network. Default database: `~/.local/share/githubgraph/graph.db`. Set `GITHUBGRAPH_DB` or use `githubgraph --db PATH scan` to isolate accounts and hosts. Use a new database for each host.

### What it stores

The database is the product: everything a scan learned about the account. It holds the names of private repositories, who owns each one, the permission the scanned account has on it, and the GitHub logins of the people who commit and open pull requests there. For organizations you own, it also holds the installed GitHub Apps and their permissions. Collaborator and team lists are not stored, so `lose` shows the scanned account's own access, not everyone who can reach a repository. File contents, tokens and webhook URLs are never stored, only the host a webhook points at.

The file is created `0600` inside a `0700` directory (`~/.local/share/githubgraph/graph.db`). On a company laptop that is company data at rest: one scan writes company repository names, who owns them, your own access level and the logins of colleagues who commit or open pull requests into your home directory. Ask before you run it against an account that is not yours, keep the file out of shared and synced folders, and delete it when you no longer need it.

A scan records every repository the account can see. To leave some out:

```sh
githubgraph scan --no-private                                   # public repositories only
githubgraph scan --exclude-org team-internal --exclude-org old-org
```

Excluded repositories are not recorded and cost no extra request; the inventory itself is still the one paginated query GitHub answers for the account. A dependency or code-search reference to an excluded repository is dropped as well, so its name does not reach the database through another repository. `diff` refuses to compare two snapshots taken with different filters, so keep the same flags when you want to compare.

Exit codes: 0 success, 1 audit warnings, outdated references, changes between snapshots or missing repository, 2 invalid input or unavailable comparison.

## Development

```sh
uv run python -m unittest discover -s tests
uv build
```

Tests use synthetic GitHub responses. To release, bump `version` in `pyproject.toml` and run the [Publish workflow](https://github.com/jrodeiro5/githubgraph/actions/workflows/publish.yml): it uploads to PyPI, then tags the commit and creates the GitHub release with the same files.

## Links

- [PyPI](https://pypi.org/project/githubgraph/) · [Releases](https://github.com/jrodeiro5/githubgraph/releases) · [Issues](https://github.com/jrodeiro5/githubgraph/issues)
- [Contributing](https://github.com/jrodeiro5/githubgraph/blob/main/CONTRIBUTING.md) · [Security policy](https://github.com/jrodeiro5/githubgraph/security/policy)
- [Atlas Framework](https://github.com/jrodeiro5/atlas-framework): GitHubGraph started as its `atlas github` command. Atlas maps your repositories, decisions and services for AI agents.

MIT licensed.
