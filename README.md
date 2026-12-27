# GitHubGraph

Which repositories can I still write to? Which permissions changed since yesterday? GitHubGraph records what the signed-in GitHub account can see, then answers those questions locally. It does not enumerate every collaborator or modify repository settings.

## Run

Python 3.10+ and [GitHub CLI](https://cli.github.com/) are required for scans. Install from a checkout with `uv tool install .` or `pipx install .`. No Python runtime dependencies.

```sh
gh auth status
githubgraph scan
githubgraph audit --json
githubgraph posture OWNER/REPO --json
githubgraph lose OWNER
githubgraph scan
githubgraph diff
```

`lose` lists recorded ownership and access edges, not a prediction of access inherited through teams. `diff` compares the last two complete, same-account snapshots, including permission changes. It refuses to compare if either of the last two is partial. `scan --limit N` limits records and follow-up checks, not the initial paginated inventory.

Use `scan --with-secure` with [gh-secure](https://github.com/GitHubSecurityLab/gh-secure) for security settings and open Code Scanning and Dependabot counts on active public repositories. Add `--all-secure` to include private ones. Access restrictions can leave fields unknown (`null`), not zero. A clean audit does not certify coverage. GitHub's protected flag covers the default branch, not every branch or every policy.

Only `scan` uses the network. The SQLite file contains sensitive account names, private repository metadata and permissions. Keep it private. Default: `~/.local/share/githubgraph/graph.db`. Set `GITHUBGRAPH_DB` or use `githubgraph --db PATH scan` to isolate accounts and hosts. Use a new database for each host.

Exit codes: 0 success, 1 audit warnings, access changes or missing repository, 2 invalid input or unavailable comparison.

## Development

```sh
uv run python -m unittest discover -s tests
uv build
```

Tests use synthetic GitHub responses. Derived from [Atlas Framework](https://github.com/jrodeiro5/atlas-framework), MIT.
