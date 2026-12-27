<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/jrodeiro5/githubgraph/main/assets/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/jrodeiro5/githubgraph/main/assets/logo-light.svg" alt="GitHubGraph" height="110">
  </picture>
</p>

<p align="center">
  <a href="https://pypi.org/project/githubgraph/"><img src="https://img.shields.io/pypi/v/githubgraph?color=2da44e" alt="PyPI version"></a>
  <a href="https://github.com/jrodeiro5/githubgraph/actions/workflows/ci.yml"><img src="https://github.com/jrodeiro5/githubgraph/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/jrodeiro5/githubgraph/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-1b2540" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-1b2540" alt="Python 3.10+">
</p>

Which repositories can I still write to? Which permissions changed since yesterday? GitHubGraph records what the signed-in GitHub account can see, then answers those questions locally. It does not enumerate every collaborator or modify repository settings.

```console
$ githubgraph diff
githubgraph diff: #2 -> #3 (+1 / -1 edges)
  - account:reader -[ACCESSES]-> repo:team/project (WRITE)
  + account:reader -[ACCESSES]-> repo:team/project (READ)
```

> Unofficial. Not affiliated with or endorsed by GitHub.

## Install

Python 3.10+ and [GitHub CLI](https://cli.github.com/) are required for scans. No Python runtime dependencies.

```sh
uv tool install githubgraph   # or: pipx install githubgraph
gh auth status
```

## Use

| Command | Answers |
|---|---|
| `githubgraph scan` | Takes a snapshot of repositories and access |
| `githubgraph audit [--json]` | What needs attention in the latest snapshot? |
| `githubgraph lose OWNER` | Which recorded access involves this account? |
| `githubgraph diff` | What changed between the last two snapshots? |
| `githubgraph posture OWNER/REPO [--json]` | How is this one repository set up? |

`lose` lists recorded ownership and access edges, not a prediction of access inherited through teams. `diff` compares the last two complete, same-account snapshots, including permission changes. It refuses to compare if either of the last two is partial. `scan --limit N` limits records and follow-up checks, not the initial paginated inventory.

Use `scan --with-secure` with [gh-secure](https://github.com/GitHubSecurityLab/gh-secure) for security settings and open Code Scanning and Dependabot counts on active public repositories. Add `--all-secure` to include private ones. Access restrictions can leave fields unknown (`null`), not zero. A clean audit does not certify coverage. GitHub's protected flag covers the default branch, not every branch or every policy.

Only `scan` uses the network. The SQLite file contains sensitive account names, private repository metadata and permissions. Keep it private. Default: `~/.local/share/githubgraph/graph.db`. Set `GITHUBGRAPH_DB` or use `githubgraph --db PATH scan` to isolate accounts and hosts. Use a new database for each host.

Exit codes: 0 success, 1 audit warnings, access changes or missing repository, 2 invalid input or unavailable comparison.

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
