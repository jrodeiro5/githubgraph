# Security

Report vulnerabilities privately through GitHub's **Report a vulnerability** button on the Security tab. Do not open a public issue.

In scope:
- the SQLite database being readable by other local users
- snapshot data or credentials leaking to output, logs or the network
- any command changing repository settings or access
- `audit` or `posture` reporting unknown data as safe

Out of scope: GitHub itself, GitHub CLI and gh-secure.
