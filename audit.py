"""Audit AI agent configs, MCP server code and tool descriptions. Read-only, offline, standard library only.

    python audit.py PATH [PATH ...] [--report out.md] [--fail-on high|medium|never]
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, urlsplit

from code_audit import audit_code
from common import ASI02, ASI03, ASI04, ASI05, ASI07, SECRET_NAME, SECRET_VALUE, finding, is_secret
from injection import audit_tool_list

SKIPPED_FOLDERS = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__"}
CODE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rs", ".java", ".cs", ".rb", ".php")
SHELLS = {"sh", "bash", "zsh", "cmd", "powershell", "pwsh"}
BROAD_PATHS = re.compile(r"^(/|~/?|[A-Za-z]:[\\/]?|\$HOME|\$\{HOME\}|%USERPROFILE%|/(home|Users)(/[^/]+)?/?|[A-Za-z]:[\\/]Users([\\/][^\\/]+)?[\\/]?)$")
PACKAGE = re.compile(r"^@?[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?([@=:][A-Za-z0-9._+-]+)?$")


def secret_places(server):
    """Names of the places holding a literal secret. Values are never returned."""
    for block in ("env", "headers"):
        entries = server.get(block)
        if isinstance(entries, dict):
            for key, value in entries.items():
                if is_secret(key, value):
                    yield f"{block}.{key}" if not SECRET_VALUE.search(key) else block
    previous = ""
    for arg in server.get("args") or []:
        arg = str(arg)
        name, eq, value = arg.partition("=")
        flagged = SECRET_VALUE.search(arg) or (eq and is_secret(name, value))
        if flagged or (previous.startswith("-") and SECRET_NAME.search(previous) and not arg.startswith("-") and is_secret(previous, arg)):
            yield "args"
        previous = arg
    url = server.get("url")
    if isinstance(url, str):
        parts = urlsplit(url)
        if parts.password or SECRET_VALUE.search(url) or any(is_secret(k, v) for k, v in parse_qsl(parts.query)):
            yield "url"


def unpinned_package(command, args):
    """Return the package or image a launcher would fetch without a fixed version, else None."""
    if command in ("npx", "bunx", "uvx", "pipx"):
        rest = [a for a in args if a != "run"]
        spec = next((rest[i + 1] for i, a in enumerate(rest[:-1]) if a in ("-p", "--package", "--from")), None)
        spec = spec or next((a for a in rest if not a.startswith("-")), None)
        if spec is None:
            return None
        pinned = re.search(r"(?<=.)(@|==)v?\d+\.\d+(\.\d+)?", spec)
        return None if pinned else spec
    if command in ("docker", "podman") and "run" in args:
        takes_value = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--mount", "--network", "-w", "--workdir", "-u", "--user", "--env-file", "--entrypoint"}
        rest = iter(args[args.index("run") + 1:])
        for a in rest:
            if a in takes_value:
                next(rest, None)
            elif not a.startswith("-"):
                last = a.rsplit("/", 1)[-1]
                pinned = "@sha256:" in a or (":" in last and not last.endswith(":latest"))
                return None if pinned else a
    return None


def audit_server(where, server):
    command = PurePosixPath(str(server.get("command", "")).replace("\\", "/")).name.lower()
    command = re.sub(r"\.(exe|cmd|bat)$", "", command)
    args = [str(a) for a in server.get("args") or []]
    # "cmd /c npx ..." is the usual Windows wrapper: judge what it launches.
    if command == "cmd" and len(args) > 1 and args[0].lower() == "/c" and args[1].lower() in ("npx", "uvx", "docker"):
        command, args = args[1].lower(), args[2:]

    for place in sorted(set(secret_places(server))):
        yield finding("High", ASI03, where, f"Plaintext secret in {place}",
                      "Rotate it, then load it from an environment variable or a secret manager.")
    joined = " ".join(args)
    if command in SHELLS:
        yield finding("High", ASI05, where, f"Server is started through a shell ({command})",
                      "Run the server binary directly with fixed arguments.")
    if re.search(r"\b(curl|wget|iwr)\b[^|]*\|\s*(sh|bash|iex|python)", joined):
        yield finding("High", ASI05, where, "Downloads code and pipes it into an interpreter",
                      "Install a reviewed, pinned release instead.")
    package = unpinned_package(command, args)
    if package:
        shown = package if PACKAGE.match(package) and not SECRET_VALUE.search(package) else "(name hidden)"
        yield finding("Medium", ASI04, where, f"Unpinned package or image: {shown}",
                      "Pin an exact version or digest and review updates.")
    if any(BROAD_PATHS.match(a.split("source=")[-1].split(",")[0]) or BROAD_PATHS.match(re.sub(r":/[^:]*(:r[ow])?$", "", a)) for a in args):
        yield finding("High", ASI02, where, "Has access to a whole drive or home directory",
                      "Limit it to the one project folder it needs, read-only where possible.")
    if "--privileged" in args:
        yield finding("High", ASI03, where, "Container runs privileged", "Remove --privileged.")
    url = server.get("url")
    if isinstance(url, str) and url.lower().startswith("http://") and urlsplit(url).hostname not in ("localhost", "127.0.0.1", "::1"):
        yield finding("High", ASI07, where, "Remote server over unencrypted HTTP", "Use HTTPS with authentication.")


def audit_config(source, config):
    """Return (findings, number of servers and permission blocks looked at)."""
    if not isinstance(config, dict):
        raise ValueError("top level is not a JSON object")
    listed = config.get("result") if isinstance(config.get("result"), dict) else config
    if isinstance(listed.get("tools"), list):  # a saved tools/list response
        return audit_tool_list(source, listed["tools"])
    findings, seen = [], 0
    groups = [("", config)]
    projects = config.get("projects")  # ~/.claude.json keeps per-project servers here
    if isinstance(projects, dict):
        groups += [(f" project {i}", p) for i, p in enumerate(projects.values(), 1) if isinstance(p, dict)]
    for label, group in groups:
        for key in ("mcpServers", "servers"):
            servers = group.get(key)
            if not isinstance(servers, dict):
                continue
            for name, server in servers.items():
                if isinstance(server, dict):
                    seen += 1
                    findings += audit_server(f"{source}{label}: {name}", server)

    permissions = config.get("permissions")
    if isinstance(permissions, dict):
        seen += 1
        where = f"{source}: permissions"
        for rule in permissions.get("allow") or []:
            if re.fullmatch(r"\*|(Bash|PowerShell)(\((\*|:\*)?\))?", str(rule)):
                findings.append(finding("High", ASI05, where, f"Any command is pre-approved: {rule}",
                                        "Allow only specific commands."))
        if permissions.get("defaultMode") == "bypassPermissions":
            findings.append(finding("High", ASI02, where, "Permission prompts are switched off",
                                    "Use a mode that asks before acting."))
    if config.get("enableAllProjectMcpServers") is True:
        seen += 1
        findings.append(finding("Medium", ASI04, source, "Every MCP server a repository ships is trusted automatically",
                                "Approve project servers one at a time."))
    return findings, seen


def cell(text):
    return re.sub(r"[\x00-\x1f]+", " ", str(text)).replace("|", "\\|").replace("<", "&lt;").replace("`", "'")


def files_to_audit(path):
    """Yield (path, name to show, whether it can be audited). A folder is searched for server code."""
    root = Path(path)
    if not root.is_dir():
        yield root, root.name, True
        return
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in SKIPPED_FOLDERS)
        for name in sorted(names):
            if name.endswith(CODE_SUFFIXES):
                file = Path(folder, name)
                yield file, file.relative_to(root).as_posix(), name.endswith(".py")


def audit_file(path, name):
    if path.suffix == ".py":
        return audit_code(name, path.read_bytes())
    return audit_config(name, json.loads(path.read_text(encoding="utf-8-sig")))


def report(findings, seen, skipped=()):
    order = {"High": 0, "Medium": 1}
    high = sum(f["severity"] == "High" for f in findings)
    lines = ["# Agent and MCP permission audit", "",
             f"Checked {seen} servers, tools and permission entries: {high} high, {len(findings) - high} medium.", ""]
    if skipped:
        lines += [f"**Not checked:** {len(skipped)} code files this tool cannot read, starting with {cell(skipped[0])}.", ""]
    if findings:
        lines += ["| Severity | Where | Problem | OWASP | Fix |", "|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda f: order[f["severity"]]):
            lines.append("| " + " | ".join(cell(f[k]) for k in ("severity", "where", "problem", "owasp", "fix")) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", metavar="PATH", help="config, saved tools/list JSON, Python server, or a folder of server code")
    parser.add_argument("--report", help="write the Markdown report to this file")
    parser.add_argument("--fail-on", choices=["high", "medium", "never"], default="high")
    args = parser.parse_args(argv)
    findings, seen, skipped = [], 0, []
    for path in args.paths:
        for file, name, supported in files_to_audit(path):
            if not supported:
                skipped.append(name)
                continue
            try:
                found, count = audit_file(file, name)
            except (OSError, ValueError, SyntaxError, RecursionError) as error:
                # A file that cannot be read must not look like a clean result.
                print(f"error: cannot audit {file}: {error}", file=sys.stderr)
                return 2
            findings += found
            seen += count
    if not seen:
        reason = f": {len(skipped)} code files are in a language this tool cannot read" if skipped else ""
        print(f"error: no MCP servers, tools or permission settings found{reason}", file=sys.stderr)
        return 2
    text = report(findings, seen, skipped)
    if args.report:
        with open(args.report, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print(text, end="")
    levels = {"high": {"High"}, "medium": {"High", "Medium"}, "never": set()}[args.fail_on]
    if any(f["severity"] in levels for f in findings):
        return 1
    return 2 if skipped and levels else 0


if __name__ == "__main__":
    sys.exit(main())
