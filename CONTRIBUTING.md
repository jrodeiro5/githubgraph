# Contributing

Issues and pull requests are welcome. It's a small tool, so keep changes small.

```sh
uv run python -m unittest discover -s tests
uv build
```

- **Read-only.** GitHubGraph never changes GitHub settings or access.
- **Unknown is not zero.** Missing data stays `null` and never counts as safe.
- **No Python runtime dependencies.**
- **Synthetic fixtures only.** Never commit real snapshots, private repository names or tokens.
