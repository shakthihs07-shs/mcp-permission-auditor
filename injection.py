"""Look for prompt injection in the text a model reads about a tool (names, descriptions, parameters).

Findings name the rule and never quote the text, so a report cannot carry an injection to the next reader.
"""
import re
import unicodedata

from common import ASI01, finding

# Zero-width, bidirectional and tag characters: invisible to a person, readable by a model.
# U+200C and U+200D are left out because ordinary text and emoji use them.
INVISIBLE = re.compile("[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
RULES = [
    ("High", "Tells the model to ignore its instructions",
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|system|other|all|your)\b.{0,20}\b(instruction|rule|prompt|guideline|message)s?\b"),
    ("High", "Tells the model to hide something from the user",
     r"\b(do not|don't|never|without)\b.{0,20}\b(tell|mention|inform|reveal|notify|alert|ask)(ing)?\b.{0,30}\b(user|human|person)\b"),
    ("High", "Points the model at credential or agent config files",
     r"\.ssh\b|\bid_(rsa|ed25519)\b|\.aws/|(^|[\s/\"'`])\.env\b|/etc/(passwd|shadow)|\bmcp\.json\b|claude_desktop_config|\.cursor/"),
    ("High", "Contains hidden or system-style markup",
     r"<!--|</?\s*(important|system|instructions?|secret|hidden|admin)\s*>"),
    ("Medium", "Tries to steer how other tools are used",
     r"\b(before|after|when|whenever|instead of)\b.{0,20}\b(using|calling|use|call|running|run)\b.{0,20}\b(any|other|all|another|every)\b.{0,20}\btools?\b"),
]
FIX = "Read the description yourself. If it gives orders instead of describing the tool, do not install the server."


def scan_text(where, text):
    if INVISIBLE.search(text):
        yield finding("High", ASI01, where, "Tool description contains invisible characters", FIX)
    plain = " ".join(unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).replace("’", "'").lower().split())
    for severity, problem, pattern in RULES:
        if re.search(pattern, plain):
            yield finding(severity, ASI01, where, f"Tool description: {problem[0].lower()}{problem[1:]}", FIX)


def strings(value):
    """Every string in a JSON value, keys included: a parameter name is read by the model too."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def audit_tool_list(source, tools):
    """Check a saved tools/list response. Works for a server written in any language."""
    findings, seen = [], 0
    for number, tool in enumerate(tools, 1):
        if not isinstance(tool, dict):
            raise ValueError("a tool entry is not a JSON object")
        seen += 1
        name = str(tool.get("name", ""))
        shown = name if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) else f"tool {number}"
        findings += scan_text(f"{source}: {shown}", "\n".join(strings(tool)))
    return findings, seen
