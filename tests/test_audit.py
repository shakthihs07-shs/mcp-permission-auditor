import contextlib
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import audit  # noqa: E402


def problems(server):
    return [f["problem"] for f in audit.audit_server("t", server)]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = audit.main(list(argv))
    return code, out.getvalue() + err.getvalue()


class Rules(unittest.TestCase):
    def test_secrets_are_found_and_never_printed(self):
        value = "ghp_" + "A1b2" * 5
        for server in ({"env": {"X": value}}, {"args": ["--api-key", value]}, {"args": [f"--token={value}"]},
                       {"url": f"https://u:{value}@h.example"}, {"headers": {"Authorization": f"Bearer {value}"}},
                       {"command": "npx", "args": [value]}):
            found = list(audit.audit_server("t", server))
            self.assertTrue(any("secret" in f["problem"] for f in found), server.keys())
            self.assertNotIn(value, str(found))

    def test_references_are_not_secrets(self):
        self.assertEqual(problems({"env": {"API_KEY": "${API_KEY}"}, "headers": {"Authorization": "Bearer %TOKEN%"}}), [])

    def test_pinning(self):
        pinned = [("npx", ["-y", "pkg@1.2.3"]), ("uvx", ["pkg==1.0.0"]), ("docker", ["run", "-e", "A=1", "img:1.4"]),
                  ("docker", ["run", "img@sha256:" + "0" * 64]), ("node", ["server.js"])]
        loose = [("npx", ["-y", "pkg"]), ("npx.cmd", ["@s/pkg@latest"]), ("uvx", ["pkg"]), ("docker", ["run", "img"]),
                 ("cmd", ["/c", "npx", "-y", "pkg"])]
        for command, args in pinned:
            self.assertEqual(problems({"command": command, "args": args}), [], args)
        for command, args in loose:
            self.assertTrue(any("Unpinned" in p for p in problems({"command": command, "args": args})), args)

    def test_broad_access(self):
        for arg in ("/", "~", "C:\\", "C:\\Users\\sam", "/home/sam", "/:/data", "type=bind,source=/,target=/x"):
            self.assertTrue(any("whole drive" in p for p in problems({"args": [arg]})), arg)
        for arg in ("./docs", "/srv/project", "C:\\Projects\\app"):
            self.assertEqual(problems({"args": [arg]}), [], arg)

    def test_local_http_is_allowed(self):
        self.assertEqual(problems({"url": "http://localhost:3000/mcp"}), [])


class CommandLine(unittest.TestCase):
    def sample(self, name):
        return os.path.join(ROOT, "samples", name)

    def test_exit_codes(self):
        self.assertEqual(run(self.sample("risky.mcp.json"), self.sample("risky-settings.json"))[0], 1)
        self.assertEqual(run(self.sample("safe.mcp.json"))[0], 0)

    def test_unreadable_or_empty_input_is_not_a_pass(self):
        self.assertEqual(run(self.sample("missing.json"))[0], 2)
        with tempfile.TemporaryDirectory() as folder:
            for name, text in (("broken.json", "{"), ("empty.json", "{}"), ("list.json", "[]")):
                path = os.path.join(folder, name)
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertEqual(run(path)[0], 2, name)

    def test_server_folders_and_tool_lists(self):
        code, text = run(self.sample("risky-server"))
        self.assertEqual((code, text.count("| High |"), text.count("| Medium |")), (1, 6, 2))
        self.assertEqual(run(self.sample("safe-server"), "--fail-on", "medium")[0], 0)
        code, text = run(self.sample("poisoned-tools.json"))
        self.assertEqual((code, "count_tickets" in text), (1, False))

    def test_code_that_cannot_be_checked_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            def write(name, text):
                with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                    handle.write(text)
            write("index.ts", "eval(x)")
            self.assertEqual(run(folder)[0], 2)
            write("server.py", "@mcp.tool()\ndef add(a: int): return a")
            code, text = run(folder)
            self.assertEqual((code, "**Not checked:** 1 code file" in text), (2, True))
            write("server.py", "def (")
            self.assertEqual(run(folder)[0], 2)


if __name__ == "__main__":
    unittest.main()
