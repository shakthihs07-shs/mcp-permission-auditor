"""Check the Python source of an MCP server. The code is parsed, never imported or run.

For every tool, the values a model can choose are followed through the function, and through other functions
in the same file, to the places where they do harm: shells, eval, SQL, file paths and web addresses.
"""
import ast
import re

from common import ASI01, ASI02, ASI03, ASI05, REFERENCE, SECRET_NAME, SECRET_VALUE, finding
from injection import scan_text

# What is known about a value. "path", "host" and "option" are dropped once the code limits that aspect.
CHOSEN = frozenset({"input", "path", "host", "option"})  # a value the model chooses
WEB = frozenset({"web"})                       # a value that came from the network
CLIENT = frozenset({"client"})                 # an HTTP client object
NOTHING = frozenset()

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "send"}
HTTP_CLIENTS = {"httpx.Client", "httpx.AsyncClient", "requests.Session", "requests.session", "aiohttp.ClientSession"}
ALWAYS_SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"}
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}
UNSAFE_LOAD = {"pickle.load", "pickle.loads", "marshal.loads", "yaml.unsafe_load"}
PATH_CALLS = {"open", "io.open", "os.open", "os.remove", "os.unlink", "os.rmdir", "os.listdir", "os.scandir", "os.walk", "os.rename",
              "os.replace", "os.makedirs", "os.mkdir", "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.copytree", "shutil.move"}
PATH_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "iterdir", "glob", "rglob", "rename"}
ADDRESS_GUARDS = {"is_private", "is_global"}
PATH_GUARDS = {"is_relative_to", "relative_to", "commonpath"}
HARMLESS_RESULT = {"int", "float", "bool", "len", "isinstance", "hash", "id", "uuid.UUID"}
HARMLESS_TYPES = {"int", "float", "bool", "Literal", "UUID", "Enum", "Context", "None"}


def is_tool(node):
    """@mcp.tool, @mcp.tool(...), @tool, and the low-level @server.call_tool()."""
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name in ("tool", "call_tool"):
            return True
    return False


def parameters(function):
    a = function.args
    return a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]


def harmless_type(annotation, named):
    """True for types that cannot carry free text, such as int, bool and Literal. `named` holds the file's own type names."""
    if annotation is None:
        return False
    if isinstance(annotation, ast.Name) and annotation.id in named:
        return harmless_type(named[annotation.id], {k: v for k, v in named.items() if k != annotation.id})
    if isinstance(annotation, ast.Subscript):
        outer = annotation.value
        name = getattr(outer, "attr", getattr(outer, "id", ""))
        if name == "Literal":
            return True
        inner = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
        if name == "Annotated":
            return harmless_type(inner[0], named)
        return name in ("Optional", "Union", "list", "List", "Context") and (name == "Context" or all(harmless_type(i, named) for i in inner))
    if isinstance(annotation, ast.BinOp):
        return harmless_type(annotation.left, named) and harmless_type(annotation.right, named)
    if isinstance(annotation, ast.Constant):
        return annotation.value is None
    return getattr(annotation, "attr", getattr(annotation, "id", "")) in HARMLESS_TYPES


class Module:
    def __init__(self, source, tree):
        self.source, self.tree, self.findings = source, tree, {}
        self.functions, self.aliases, self.results, self.tool = {}, {}, {}, ""
        self.named = {t.id: n.value for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
        self.checks_addresses = any(isinstance(n, ast.Attribute) and n.attr in ADDRESS_GUARDS for n in ast.walk(tree))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def add(self, node, severity, owasp, problem, fix):
        found = finding(severity, owasp, f"{self.source}:{node.lineno} {self.tool}".strip(), problem, fix)
        self.findings.setdefault((node.lineno, problem), found)

    def dotted(self, node):
        """Full name of what is called, with import aliases resolved: sp.run -> subprocess.run."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        return ".".join([self.aliases.get(node.id, node.id)] + parts[::-1])

    # Functions

    def run(self, function, known):
        """Follow a function whose parameters carry these labels. Return the labels of what it returns."""
        key = (function, tuple(sorted((k, v) for k, v in ((k, tuple(sorted(v))) for k, v in known.items()) if v)))
        if key in self.results:  # already followed, or a function that calls itself
            return self.results[key]
        self.results[key] = NOTHING
        guarded = any(isinstance(n, ast.Attribute) and n.attr in PATH_GUARDS for n in ast.walk(function))
        clients = {p.arg: CLIENT for p in parameters(function) if p.annotation is not None and self.dotted(p.annotation) in HTTP_CLIENTS}
        frame = Frame(self, clients | {k: v - {"path"} if guarded else v for k, v in known.items()})
        frame.block(function.body)
        self.results[key] = frame.returned
        return frame.returned

    def audit(self):
        added = {a.id for n in ast.walk(self.tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "add_tool"
                 for a in n.args[:1] if isinstance(a, ast.Name)}
        tools = [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and (is_tool(n) or n.name in added)]
        for tool in tools:
            self.tool = tool.name
            chosen = {p.arg: CHOSEN for p in parameters(tool) if p.arg not in ("self", "cls", "ctx") and not harmless_type(p.annotation, self.named)}
            if "web" in self.run(tool, chosen):
                self.add(tool, "Medium", ASI01, "Returns content from the web to the model, which can carry hidden instructions",
                         "Mark it as untrusted data, and require approval for tools that send, write or run anything in the same session.")
            text = [ast.get_docstring(tool) or ""] + self.constants(tool.decorator_list + [tool.args])
            self.describe(tool, text)
        self.tool = ""
        declared = 0
        for node in ast.walk(self.tree):  # low-level servers list their tools as Tool(name=..., description=...)
            if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) == "Tool":
                declared += 1
                self.describe(node, self.constants([node]))
        self.secrets()
        return list(self.findings.values()), len(tools) + declared

    def describe(self, node, text):
        where = f"{self.source}:{node.lineno} {self.tool}".strip()
        for found in scan_text(where, "\n".join(text)):
            self.findings.setdefault((node.lineno, found["problem"]), found)

    def secrets(self):
        for node in ast.walk(self.tree):
            pairs = []
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                pairs = [(getattr(t, "id", getattr(t, "attr", "")), node.value) for t in targets]
            elif isinstance(node, ast.Call):
                pairs = [(k.arg or "", k.value) for k in node.keywords]
            named = any(SECRET_NAME.search(n) and isinstance(v, ast.Constant) and isinstance(v.value, str)
                        and re.fullmatch(r"\S{8,}", v.value) and re.search(r"\d", v.value) and not REFERENCE.match(v.value)
                        and "://" not in v.value for n, v in pairs)
            token = isinstance(node, ast.Constant) and isinstance(node.value, str) and SECRET_VALUE.search(node.value)
            if named or token:
                self.add(node, "High", ASI03, "Secret written in the source code",
                         "Rotate it, then load it from an environment variable or a secret manager.")

    def constants(self, nodes):
        """All text in these nodes, including text kept in a named constant at the top of the file."""
        found = [n for node in nodes for n in ast.walk(node)]
        found += [n for name in found if isinstance(name, ast.Name) and name.id in self.named for n in ast.walk(self.named[name.id])]
        return [n.value for n in found if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def rejects_options(test):
    """Names checked with `if x.startswith("-"): raise`, also written `x and x.startswith("-")`."""
    if isinstance(test, ast.BoolOp):
        found = [name for part in test.values for name in rejects_options(part)]
        others = {part.id for part in test.values if isinstance(part, ast.Name)}
        simple = all(isinstance(part, ast.Name) or rejects_options(part) for part in test.values)
        return found if isinstance(test.op, ast.Or) or (simple and len(found) == 1 and others <= set(found)) else []
    if (isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr == "startswith" and isinstance(test.func.value, ast.Name)
            and test.args and isinstance(test.args[0], ast.Constant) and test.args[0].value == "-"):
        return [test.func.value.id]
    return []


class Frame:
    """One pass through a function body, tracking what each variable carries."""

    def __init__(self, module, env):
        self.module, self.env, self.returned = module, dict(env), NOTHING

    def block(self, statements):
        for statement in statements:
            self.statement(statement)

    def branches(self, *blocks, clean=()):
        """Any of the blocks may run, so a variable keeps every label it could have. `clean` names are safe in the first."""
        start, merged = self.env, dict(self.env)
        for body in blocks:
            self.env = {**start, **{name: NOTHING for name in clean}}
            clean = ()
            self.block(body)
            if not (body and isinstance(body[-1], (ast.Return, ast.Raise))):
                for name, labels in self.env.items():
                    merged[name] = merged.get(name, NOTHING) | labels
        self.env = merged

    def loop(self, node):
        """Repeat until nothing new is learned: a later line can feed an earlier one. Labels only grow, so it ends."""
        before = None
        while before != self.env:
            before = self.env
            self.branches(node.body)
        self.block(node.orelse)

    def bind(self, target, labels):
        if isinstance(target, ast.Name):
            self.env[target.id] = labels
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, labels)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, labels)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            root = target.value
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name) and root.id != "self":
                self.env[root.id] = self.env.get(root.id, NOTHING) | labels

    def statement(self, node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not is_tool(node):  # tools are followed on their own
                outer, self.env = self.env, dict(self.env)
                returned = self.returned
                self.block(node.body)
                self.env, self.returned = outer, returned
        elif isinstance(node, ast.Assign):
            labels = self.labels(node.value)
            for target in node.targets:
                self.bind(target, labels)
        elif isinstance(node, ast.AnnAssign):
            if node.value:
                self.bind(node.target, self.labels(node.value))
        elif isinstance(node, ast.AugAssign):
            self.bind(node.target, self.labels(node.target) | self.labels(node.value))
        elif isinstance(node, ast.Return):
            self.returned |= self.labels(node.value)
        elif isinstance(node, ast.If):
            self.labels(node.test)
            self.branches(node.body, node.orelse, clean=self.allowlisted(node.test, ast.In))
            if isinstance(node.body[-1], (ast.Return, ast.Raise, ast.Continue)):
                self.env.update({n: NOTHING for n in self.allowlisted(node.test, ast.NotIn)})
                for name in rejects_options(node.test):
                    self.env[name] = self.env.get(name, NOTHING) - {"option"}
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.bind(node.target, self.labels(node.iter))
            self.loop(node)
        elif isinstance(node, ast.While):
            self.labels(node.test)
            self.loop(node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                labels = self.labels(item.context_expr)
                if item.optional_vars:
                    self.bind(item.optional_vars, labels)
            self.block(node.body)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            self.block(node.body)
            self.branches(node.orelse, *(h.body for h in node.handlers))
            self.block(node.finalbody)
        elif isinstance(node, ast.Match):
            labels = self.labels(node.subject)
            for case in node.cases:
                for part in ast.walk(case.pattern):
                    for name in (getattr(part, "name", None), getattr(part, "rest", None)):
                        if isinstance(name, str):
                            self.env[name] = labels
            self.branches(*(case.body for case in node.cases))
        elif not isinstance(node, ast.ClassDef):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.labels(child)

    def allowlisted(self, test, operator):
        """Names compared with a fixed list: `if command not in ALLOWED: raise`."""
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], operator)
                and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], (ast.Name, ast.Attribute, ast.Set, ast.List, ast.Tuple, ast.Dict))
                and not self.labels(test.comparators[0])):
            return [test.left.id]
        return []

    # Expressions

    def labels(self, node):
        if node is None or isinstance(node, (ast.Constant, ast.Lambda)):
            return NOTHING
        if isinstance(node, ast.Name):
            return self.env.get(node.id, NOTHING)
        if isinstance(node, ast.Attribute):
            return NOTHING if node.attr in ("status_code", "status", "ok", "hexsha") else self.labels(node.value)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Compare):
            for child in [node.left] + node.comparators:
                self.labels(child)
            return NOTHING
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            self.returned |= self.labels(node.value)
            return NOTHING
        if isinstance(node, ast.NamedExpr):
            labels = self.labels(node.value)
            self.bind(node.target, labels)
            return labels
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                self.bind(generator.target, self.labels(generator.iter))
        labels = NOTHING
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                labels |= self.labels(child)
        return labels - {"host"} if self.fixed_host(node) else labels

    def fixed_host(self, node):
        """True when text starts with a fixed address, so the model can only change what follows it."""
        parts = []
        if isinstance(node, ast.JoinedStr):
            parts = node.values
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            while isinstance(node, ast.BinOp):
                parts.insert(0, node.right)
                node = node.left
            parts.insert(0, node)
        if not parts:
            return False
        first, second = parts[0], parts[1] if len(parts) > 1 else None
        if isinstance(first, ast.Constant):
            return bool(re.match(r"https?://[^/]+/", str(first.value)))
        value = first.value if isinstance(first, ast.FormattedValue) else first
        return not self.labels(value) and isinstance(second, ast.Constant) and str(second.value).startswith("/")

    def call(self, node):
        name = self.module.dotted(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        owner = self.labels(node.func.value) if method else NOTHING
        args = [self.labels(a) for a in node.args]
        keywords = {k.arg: self.labels(k.value) for k in node.keywords}
        first = args[0] if args else keywords.get("args", NOTHING)
        everything = owner.union(*args, *keywords.values()) - {"client"}
        outside = everything & {"input", "web"}

        self.check_execution(node, name, first, outside)
        self.check_data(node, name, method, first, owner, args, keywords)

        http = name.split(".")[0] in ("requests", "httpx") and method in HTTP_VERBS
        if http or name == "urllib.request.urlopen" or ("client" in owner and method in HTTP_VERBS):
            position = 1 if method in ("request", "stream") else 0
            address = keywords.get("url", args[position] if len(args) > position else NOTHING)
            if "host" in address:
                if self.module.checks_addresses:
                    self.module.add(node, "Medium", ASI02, "The model chooses which web address is opened; the file has a private address check",
                                    "Confirm the check covers this request, its redirects and the address actually connected to.")
                else:
                    self.module.add(node, "High", ASI02, "The model chooses which web address is opened, including internal ones",
                                    "Allow a fixed list of hosts and block private addresses and redirects.")
            return WEB
        if name in HTTP_CLIENTS:
            return CLIENT
        if name in HARMLESS_RESULT:
            return NOTHING
        # A function in the same file: follow the values into it.
        local = node.func.id if isinstance(node.func, ast.Name) else method if isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") in ("self", "cls") else ""
        function = self.module.functions.get(local)
        if function:
            names = [p.arg for p in function.args.posonlyargs + function.args.args if p.arg not in ("self", "cls")]
            known = dict(zip(names, args))
            known.update({k: v for k, v in keywords.items() if k})
            rest, more = function.args.vararg, function.args.kwarg
            if rest:
                known[rest.arg] = NOTHING.union(*args[len(names):])
            if more:
                known[more.arg] = NOTHING.union(*(v for k, v in keywords.items() if k not in names))
            return self.module.run(function, known)
        return everything

    def check_execution(self, node, name, first, outside):
        add = self.module.add
        if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec") and first & {"input", "web"}:
            add(node, "High", ASI05, f"Tool input or web content is run as Python code ({name.split('.')[-1]})", "Parse the input instead, for example with ast.literal_eval or json.loads.")
        if (name in UNSAFE_LOAD or (name == "yaml.load" and "Safe" not in ast.dump(node))) and first & {"input", "web"}:
            add(node, "High", ASI05, "Tool input or web content is loaded in a format that can run code", "Use json, or yaml.safe_load.")
        shell = next((k.value for k in node.keywords if k.arg == "shell"), None)
        shell_on = shell is not None and not (isinstance(shell, ast.Constant) and not shell.value)
        if (name in ALWAYS_SHELL or (name in SUBPROCESS and shell_on)) and first & {"input", "web"}:
            add(node, "High", ASI05, "Tool input reaches a shell command", "Pass a list of arguments without a shell, and allow only known values.")
        elif name in SUBPROCESS or name == "asyncio.create_subprocess_exec":
            command = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
            words = node.args if name.startswith("asyncio") else command.elts if isinstance(command, (ast.List, ast.Tuple)) else None
            if words is None:
                if first & {"input", "web"}:
                    add(node, "High", ASI05, "Tool input chooses the program or its options", "Fix the program in code and allow only known values.")
                return
            if words and self.labels(words[0]) & {"input", "web"}:
                add(node, "High", ASI05, "Tool input chooses the program or its options", "Fix the program in code and allow only known values.")
            self.check_options(node, words[1:])
        elif re.search(r"(^|\.)git\.[a-z_]+$", name) and name.count(".") > 1:  # GitPython: repo.git.checkout(...)
            self.check_options(node, node.args)

    def check_options(self, node, words):
        for word in words:
            if isinstance(word, ast.Constant) and word.value == "--":
                break
            if self.labels(word) & {"option", "web"} and not (isinstance(word, ast.JoinedStr) and isinstance(word.values[0], ast.Constant)):
                self.module.add(node, "Medium", ASI05, "Tool input can add options to a command", 'Put "--" before the value if the program supports it, or reject values that start with "-".')

    def check_data(self, node, name, method, first, owner, args, keywords):
        add = self.module.add
        if method in ("execute", "executemany", "executescript") and first & {"input", "web"}:
            add(node, "High", ASI02, "SQL text is built from tool input", "Use query parameters, and a read-only database account.")
        if (name in PATH_CALLS and any("path" in a for a in args[:2] + [keywords.get("file", NOTHING)])) or (method in PATH_METHODS and "path" in owner):
            add(node, "High", ASI02, "The model chooses the file path, and nothing keeps it in one folder", "Resolve the path and check it with is_relative_to before using it.")


def audit_code(source, code):
    """Return (findings, number of tools). Raises SyntaxError or ValueError when the file cannot be parsed."""
    return Module(source, ast.parse(code)).audit()
