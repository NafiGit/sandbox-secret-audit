"""All secrets below are fake, and assembled so this file holds no token-shaped strings."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import sandbox_secret_audit as audit

AWS = "AKIA" + "FAKEFAKEFAKE1234"
GHP = "ghp_" + "Fake" * 9
PAT = "github_" + "pat_" + "Fake" * 10
PASSWORD = "fake-hunter2-value"
BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
END = "-----END RSA " + "PRIVATE KEY-----"
KEY_BODY = "RkFLRUtFWUJPRFk="
SECRETS = [AWS, GHP, PAT, PASSWORD, KEY_BODY, "multi-line-fake"]

SAMPLE = "\n".join([
    "aws: " + AWS, "x " + GHP, PAT, 'api_key = "%s"' % PASSWORD,
    '{"password": "%s", "auth_token": "%s"}' % (PASSWORD, PASSWORD),
    BEGIN, KEY_BODY, END])
ENV = "\n".join([
    "# comment", "export DB_URL=postgres://u:%s@h/db" % PASSWORD, "EMPTY=",
    'CERT="first', KEY_BODY, 'multi-line-fake"', "GH=" + GHP])


class Workspace(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name

    def write(self, name, data):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data.encode() if isinstance(data, str) else data)

    def run_cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = audit.main([self.root, *args])
        return code, output.getvalue()


class Detection(unittest.TestCase):
    def test_types_and_lines(self):
        found = [(f["line"], f["type"]) for f in audit.scan_text(SAMPLE)]
        self.assertEqual(found, [
            (1, "aws_access_key_id"), (2, "github_token"), (3, "github_token"),
            (4, "credential_assignment"), (5, "credential_assignment"),
            (5, "credential_assignment"), (6, "private_key")])

    def test_env_file(self):
        found = [(f["line"], f["type"], f["preview"]) for f in audit.scan_text(ENV, "a/.env")]
        self.assertEqual([f[:2] for f in found], [
            (1, "env_file"), (2, "env_variable"), (4, "env_variable"), (7, "github_token")])
        self.assertNotIn("first", str(found))

    def test_code_references_are_ignored(self):
        for line in ['token = os.environ["X"]', "password = get_password()", "password: str",
                     "api_key = None", "token = ${TOKEN}", "max_tokens = 4096",
                     "if token == expected:", 'password = ""']:
            self.assertEqual(audit.scan_text(line), [], line)

    def test_unclosed_key_or_quote_does_not_hide_later_lines(self):
        for text, name in [(BEGIN + "\nx = 1\npassword = " + PASSWORD, "a.py"),
                           ('A="oops\nB_TOKEN=' + PASSWORD, ".env")]:
            last = len(text.split("\n"))
            self.assertIn((last, "credential_assignment"),
                          [(f["line"], f["type"]) for f in audit.scan_text(text, name)])

    def test_example_env_is_not_an_env_file(self):
        self.assertEqual(audit.scan_text("PORT=3000", ".env.example"), [])


class CommandLine(Workspace):
    def test_never_prints_values(self):
        self.write("src/config.txt", SAMPLE)
        self.write(".env", ENV)
        self.write("notes/%s.txt" % GHP, "password=" + PASSWORD)
        for args in ([], ["--json"]):
            code, output = self.run_cli(*args)
            self.assertEqual(code, 1)
            for secret in SECRETS:
                self.assertNotIn(secret, output)

    def test_json_shape(self):
        self.write("a.py", 'token = "%s"' % PASSWORD)
        code, output = self.run_cli("--json")
        report = json.loads(output)
        self.assertEqual((code, report["count"]), (1, 1))
        self.assertEqual(report["findings"][0], {
            "file": "a.py", "line": 1, "type": "credential_assignment", "preview": "token = ****"})

    def test_skips(self):
        self.write(".git/config", GHP)
        self.write("node_modules/p/index.js", GHP)
        self.write("image.bin", b"\0" + GHP.encode())
        self.write("big.log", GHP + "x" * audit.MAX_BYTES)
        os.symlink("/etc/hostname", os.path.join(self.root, "link"))
        findings, skipped = audit.scan_directory(self.root)
        self.assertEqual(findings, [])
        self.assertEqual({s["file"] for s in skipped}, {"image.bin", "big.log", "link"})

    def test_unscanned_env_file_is_still_listed(self):
        self.write(".env", b"\0binary")
        self.assertEqual(self.run_cli()[0], 1)

    def test_clean_and_bad_directory(self):
        self.write("a.txt", "hello")
        self.assertEqual(self.run_cli()[0], 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            audit.main([os.path.join(self.root, "missing")])
        self.assertEqual(raised.exception.code, 2)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class BrowserParity(unittest.TestCase):
    def test_javascript_matches_python(self):
        with open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8") as handle:
            engine = re.search(r'<script id="engine">(.*?)</script>', handle.read(), re.S).group(1)
        cases = [[SAMPLE, "pasted.txt"], [ENV, ".env"], [ENV.replace("\n", "\r\n"), "x.env"],
                 [BEGIN + "\nx = 1\npassword = hunter22", "a.py"], ['A="oops\nB=1', ".env"],
                 ["max_tokens = 4096\ntoken = f()\nsecret: 'a b c d'", "c.yml"]]
        script = engine + """
const cases = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify({demo: DEMO, results: cases.map(c => scanText(...c))
  .concat([scanText(DEMO, "demo.env")])}));
"""
        result = subprocess.run(["node", "-e", script], input=json.dumps(cases),
                                capture_output=True, text=True, check=True)
        out = json.loads(result.stdout)
        expected = [audit.scan_text(*c) for c in cases]
        expected.append(audit.scan_text(out["demo"], "demo.env"))
        self.assertEqual(out["results"], expected)
        self.assertEqual({f["type"] for f in expected[-1]}, set(audit.TYPES))

    def test_demo_page_buttons(self):
        with open(os.path.join(os.path.dirname(__file__), "index.html"), encoding="utf-8") as handle:
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", handle.read(), re.S)
        stub = """
const el = () => ({value: "", textContent: "", kids: [],
  append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; }});
const ids = {}, document = {getElementById: i => ids[i] ||= el(), createElement: el};
const text = n => n.textContent + n.kids.map(text).join(" ");
"""
        actions = """
ids.demo.onclick();
const shown = text(ids.results), note = ids.source.textContent, raw = ids.text.value;
ids.clear.onclick();
console.log(JSON.stringify({shown, note, raw, after: ids.text.value + text(ids.results)}));
"""
        result = subprocess.run(["node", "-e", stub + "".join(scripts) + actions],
                                capture_output=True, text=True, check=True)
        out = json.loads(result.stdout)
        self.assertIn("DEMO DATA ONLY", out["note"])
        self.assertIn("Rotation checklist", out["shown"])
        for secret in ("AKIA" + "DEMO", "ghp_demo", "not-a-real", "ZGVtby"):
            self.assertIn(secret, out["raw"])
            self.assertNotIn(secret, out["shown"])
        self.assertEqual(out["after"], "")


if __name__ == "__main__":
    unittest.main()
