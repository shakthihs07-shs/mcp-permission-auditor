# Tried on real servers

The code checks were run on the official [MCP reference servers](https://github.com/modelcontextprotocol/servers) at commit `27190e1` (18 December 2026). The code was read, never run. Each finding was checked by hand.

| Server | Tools checked | Result |
|---|---|---|
| fetch | 1 | 2 medium, both accurate: the model chooses the web address (the server has a private address check), and web content goes to the model. That is what the server is for |
| git | 15 | No findings |
| time | 3 | No findings |
| everything, filesystem, memory, sequentialthinking | 0 | Not checked: TypeScript |

No vulnerability was found, and none is claimed.

## What it changed

The first run reported nothing at all, not even for fetch. The auditor did not understand requests built in two steps, functions that `yield`, descriptions kept in a constant, or commands run through GitPython. These were added with tests. One false alarm (a value that can only be a commit hash) was removed.

## Would it notice a missing check?

In a copy of the git server, 13 safety checks were removed one at a time. The auditor noticed **6 of 13**.

- 4 of the 7 misses are still safe without the check, because the value becomes a commit hash or part of a `--since=` style option.
- 3 are real misses: a command name chosen at run time (2), and a GitPython method the auditor does not know (1).

The auditor was adjusted using these same servers, so expect it to do worse on code it has not seen.
