# AI agent and MCP permission auditor

AI agents get their tools through MCP (Model Context Protocol) servers, and the config files that connect them often hold credentials and broad permissions. This read-only script audits those files and maps each finding to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025-12-09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/).

One Python file, no dependencies, works offline. Secret values are never printed.

```
python audit.py samples/risky.mcp.json samples/risky-settings.json
```

See the [sample report](docs/sample-report.md).

## What it checks

| Check | Severity | OWASP |
|---|---|---|
| Plaintext secret in env, headers, arguments or URL | High | ASI03 |
| Privileged container | High | ASI03 |
| Access to a whole drive or home directory | High | ASI02 |
| Permission prompts switched off | High | ASI02 |
| Server started through a shell, or a download piped into an interpreter | High | ASI05 |
| Any shell command pre-approved | High | ASI05 |
| Remote server over plain HTTP | High | ASI07 |
| Unpinned npx, uvx, pipx or Docker package | Medium | ASI04 |
| Every project MCP server trusted automatically | Medium | ASI04 |

The mapping and severities are my own judgement, not an OWASP rating.

## Which files

Any JSON file with an `mcpServers` or `servers` block, such as `.mcp.json`, `claude_desktop_config.json` or `~/.claude.json`, and Claude Code `settings.json` permissions.

Exit codes for CI: `0` clean, `1` findings at the `--fail-on` level (default `high`), `2` a file could not be audited. An unreadable or empty file is never reported as clean.

## Limits

- It reads configuration only. It does not connect to servers, inspect their code or tool descriptions, or detect prompt injection.
- Secrets are found by common token formats and by names such as `token` or `password`, so unusual ones can be missed.
- JSON with comments and TOML configs are not supported.
- Other MCP scanners exist. This one is deliberately small, so every rule can be read and explained.

## Tests

```
python -m unittest discover -s tests
```

All sample configs are fictional.
