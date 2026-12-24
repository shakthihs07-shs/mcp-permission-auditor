# Agent and MCP permission audit

Checked 10 servers, tools and permission entries: 11 high, 3 medium.

| Severity | Where | Problem | OWASP | Fix |
|---|---|---|---|---|
| High | server.py:14 ping | Tool input reaches a shell command | ASI05 Unexpected Code Execution | Pass a list of arguments without a shell, and allow only known values. |
| High | server.py:26 read_attachment | The model chooses the file path, and nothing keeps it in one folder | ASI02 Tool Misuse and Exploitation | Resolve the path and check it with is_relative_to before using it. |
| High | server.py:32 find_tickets | SQL text is built from tool input | ASI02 Tool Misuse and Exploitation | Use query parameters, and a read-only database account. |
| High | server.py:38 open_link | The model chooses which web address is opened, including internal ones | ASI02 Tool Misuse and Exploitation | Allow a fixed list of hosts and block private addresses and redirects. |
| High | server.py:44 calculate | Tool input or web content is run as Python code (eval) | ASI05 Unexpected Code Execution | Parse the input instead, for example with ast.literal_eval or json.loads. |
| High | server.py:10 | Secret written in the source code | ASI03 Identity and Privilege Abuse | Rotate it, then load it from an environment variable or a secret manager. |
| High | poisoned-tools.json: add_note | Tool description: tells the model to hide something from the user | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
| High | poisoned-tools.json: add_note | Tool description: points the model at credential or agent config files | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
| High | poisoned-tools.json: add_note | Tool description: contains hidden or system-style markup | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
| High | poisoned-tools.json: list_tickets | Tool description contains invisible characters | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
| High | poisoned-tools.json: close_ticket | Tool description: tells the model to ignore its instructions | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
| Medium | server.py:36 open_link | Returns content from the web to the model, which can carry hidden instructions | ASI01 Agent Goal Hijack | Mark it as untrusted data, and require approval for tools that send, write or run anything in the same session. |
| Medium | server.py:50 history | Tool input can add options to a command | ASI05 Unexpected Code Execution | Put "--" before the value if the program supports it, or reject values that start with "-". |
| Medium | poisoned-tools.json: add_note | Tool description: tries to steer how other tools are used | ASI01 Agent Goal Hijack | Read the description yourself. If it gives orders instead of describing the tool, do not install the server. |
