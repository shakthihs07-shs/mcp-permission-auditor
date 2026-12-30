# AI agent and MCP permission auditor

[![CI](https://github.com/shakthihs07-shs/mcp-permission-auditor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shakthihs07-shs/mcp-permission-auditor/actions/workflows/ci.yml)

**[Sample audit](docs/sample-report.md)** · **[Test on the official MCP servers](docs/real-servers.md)** · **[Portfolio](https://shakthihs07-shs.github.io/)**

<img src="docs/preview.png" alt="Sample audit: 8 high and 3 medium findings, including a plaintext secret and pre-approved commands" width="560">

*Summary of real output from the tool, on fictional sample data.*

AI agents get their tools through MCP (Model Context Protocol) servers. This read-only script audits three things and maps each finding to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025-12-09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/):

1. **Configuration**: credentials, permissions and unpinned packages
2. **Server code** (Python): can a value the model chooses reach a shell, `eval`, SQL, a file path or a web address?
3. **Prompt injection**: instructions hidden in tool descriptions, and tools that pass web content to the model

No dependencies, works offline. Server code is parsed, never imported or run. Secret values and suspicious text are never printed, so a report cannot leak a key or carry an injection to the next reader.

```
python audit.py samples/risky.mcp.json samples/risky-settings.json
python audit.py samples/risky-server samples/poisoned-tools.json
```

See the sample reports for [configs](docs/sample-report.md) and for [code and tool descriptions](docs/sample-code-report.md).

## What it checks

### Configuration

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

### Server code

| Check | Severity | OWASP |
|---|---|---|
| Tool input reaches a shell, or chooses the program | High | ASI05 |
| Tool input or web content is run as code (`eval`, `exec`, `pickle`, unsafe YAML) | High | ASI05 |
| SQL text built from tool input | High | ASI02 |
| The model chooses the file path, and nothing keeps it in one folder | High | ASI02 |
| The model chooses which web address is opened (Medium if the file has a private address check) | High | ASI02 |
| Secret written in the source code | High | ASI03 |
| Tool input can add options to a command | Medium | ASI05 |

Values are followed through variables, branches, loops and other functions in the same file. Common fixes are recognised: allowlists, `is_relative_to`, query parameters, fixed hosts, refusing values that start with `-`, and types such as `int` or `Literal`. `samples/safe-server` is the risky server with its mistakes fixed.

### Prompt injection

| Check | Severity | OWASP |
|---|---|---|
| Description tells the model to ignore its instructions | High | ASI01 |
| Description tells the model to hide something from the user | High | ASI01 |
| Description points at credential or agent config files | High | ASI01 |
| Invisible characters, hidden comments or system-style tags | High | ASI01 |
| Description tries to steer how other tools are used | Medium | ASI01 |
| Tool returns web content to the model | Medium | ASI01 |

The mapping and severities are the author's judgement, not an OWASP rating.

## What you can give it

- A JSON file with an `mcpServers` or `servers` block, such as `.mcp.json`, `claude_desktop_config.json` or `~/.claude.json`, or Claude Code `settings.json` permissions
- A Python server file, or a folder of server code
- A saved `tools/list` response as JSON, which covers the descriptions of a server written in any language

Exit codes for CI: `0` clean, `1` findings at the `--fail-on` level (default `high`), `2` a file could not be audited. An unreadable or empty file is never reported as clean, and neither is a folder with code in another language: the report lists it as not checked.

## Tried on real code

Run on the official MCP reference servers: 3 Python servers with 19 tools gave 2 medium findings, both accurate. With 13 safety checks removed one at a time from a copy of the git server, it noticed 6. [Details](docs/real-servers.md).

## Limits

- **No findings does not mean safe.** Prompt injection is found by known patterns in English, so a reworded or translated one gets through.
- It finds injection in tool descriptions, not in the data a tool returns at run time. It does not connect to servers.
- Code checks are for Python and follow values inside one file, not across files or through objects. Reading the code is still needed.
- An allowlist or path check is recognised by its shape. Whether it is correct is not proven.
- Secrets are found by common token formats and by names such as `token` or `password`, so unusual ones can be missed.
- JSON with comments and TOML configs are not supported.
- Other MCP scanners exist. This one is deliberately small, so every rule can be read and explained.

## Tests

```
python -m unittest discover -s tests
```

All samples are fictional. The risky server is never run.
