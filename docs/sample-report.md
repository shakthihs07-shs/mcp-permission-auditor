# Agent and MCP permission audit

Checked 7 servers, tools and permission entries: 8 high, 3 medium.

| Severity | Where | Problem | OWASP | Fix |
|---|---|---|---|---|
| High | risky.mcp.json: files | Has access to a whole drive or home directory | ASI02 Tool Misuse and Exploitation | Limit it to the one project folder it needs, read-only where possible. |
| High | risky.mcp.json: tickets | Plaintext secret in env.TICKETS_API_TOKEN | ASI03 Identity and Privilege Abuse | Rotate it, then load it from an environment variable or a secret manager. |
| High | risky.mcp.json: crm | Remote server over unencrypted HTTP | ASI07 Insecure Inter-Agent Communication | Use HTTPS with authentication. |
| High | risky.mcp.json: helper | Server is started through a shell (bash) | ASI05 Unexpected Code Execution | Run the server binary directly with fixed arguments. |
| High | risky.mcp.json: helper | Downloads code and pipes it into an interpreter | ASI05 Unexpected Code Execution | Install a reviewed, pinned release instead. |
| High | risky.mcp.json: db | Container runs privileged | ASI03 Identity and Privilege Abuse | Remove --privileged. |
| High | risky-settings.json: permissions | Any command is pre-approved: Bash(*) | ASI05 Unexpected Code Execution | Allow only specific commands. |
| High | risky-settings.json: permissions | Permission prompts are switched off | ASI02 Tool Misuse and Exploitation | Use a mode that asks before acting. |
| Medium | risky.mcp.json: files | Unpinned package or image: @example/server-filesystem | ASI04 Agentic Supply Chain Vulnerabilities | Pin an exact version or digest and review updates. |
| Medium | risky.mcp.json: db | Unpinned package or image: example/db-mcp:latest | ASI04 Agentic Supply Chain Vulnerabilities | Pin an exact version or digest and review updates. |
| Medium | risky-settings.json | Every MCP server a repository ships is trusted automatically | ASI04 Agentic Supply Chain Vulnerabilities | Approve project servers one at a time. |
