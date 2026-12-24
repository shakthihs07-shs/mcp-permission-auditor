"""Shared by the config, code and prompt injection checks."""
import re

# OWASP Top 10 for Agentic Applications 2026
ASI01 = "ASI01 Agent Goal Hijack"
ASI02 = "ASI02 Tool Misuse and Exploitation"
ASI03 = "ASI03 Identity and Privilege Abuse"
ASI04 = "ASI04 Agentic Supply Chain Vulnerabilities"
ASI05 = "ASI05 Unexpected Code Execution"
ASI07 = "ASI07 Insecure Inter-Agent Communication"

SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_\w{8,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{8,})")
SECRET_NAME = re.compile(r"(token|secret|passw|api[_-]?key|authorization|credential)", re.I)
REFERENCE = re.compile(r"^(Bearer |Basic |token )?(\$\{[^}]+\}|\$[A-Za-z_]\w*|%\w+%|<[^>]+>)$")


def finding(severity, owasp, where, problem, fix):
    return {"severity": severity, "owasp": owasp, "where": where, "problem": problem, "fix": fix}


def is_secret(name, value):
    if not isinstance(value, str) or not value or REFERENCE.match(value):
        return False
    return bool(SECRET_VALUE.search(value) or SECRET_NAME.search(name))
