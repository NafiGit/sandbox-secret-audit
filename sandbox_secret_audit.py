#!/usr/bin/env python3
"""List secrets that may need rotation after a sandbox breach. Never prints values."""
import argparse
import json
import os
import re
import stat
import sys

MAX_BYTES = 1024 * 1024
SKIP_DIRS = {".git", "node_modules"}

# Order here is the order of the rotation checklist.
TYPES = {
    "aws_access_key_id": ("AWS access key IDs",
        "Deactivate the key in IAM, issue a new one (with its secret key), review CloudTrail, then delete the old one."),
    "github_token": ("GitHub tokens",
        "Revoke in GitHub Settings > Developer settings (or the app that issued it), reissue with least scope, check the security log."),
    "private_key": ("Private keys",
        "Generate a new key pair, remove the old public key or certificate everywhere it is trusted."),
    "credential_assignment": ("API keys, passwords and tokens",
        "Revoke or change each one at the service that issued it, then update whatever uses it."),
    "env_variable": (".env variables",
        "Check each variable. Rotate it if it is a credential (including passwords inside URLs)."),
    "env_file": (".env files",
        "Treat the whole file as exposed. Review every entry, including ones this tool could not classify."),
}

TOKEN_PATTERNS = [
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("github_token", re.compile(r"(gh[pousr]_)[A-Za-z0-9]{20,}")),
    ("github_token", re.compile(r"(github_pat_)[A-Za-z0-9_]{22,}")),
]
KEY_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
# Base64 body or armor header. Any other line ends a key block, even without a footer.
KEY_MATERIAL = re.compile(r"^\s*(?:[A-Za-z0-9+/]*={0,2}|(?:Proc-Type|DEK-Info|Version|Comment):.*)\s*$")
ASSIGNMENT = re.compile(
    r"""(?<![\w.-])["']?([\w.-]*(?:api[_-]?key|secret|passwd|password|token)[\w.-]*)["']?"""
    r"""\s*(?::=|=>|=(?!=)|:(?![:=]))\s*"""
    r"""("[^"]{4,}"|'[^']{4,}'|["']?[^\s"',]{4,})""",
    re.IGNORECASE | re.ASCII)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*(.*)$", re.ASCII)
# Unquoted values that are code or placeholders rather than literal secrets.
NOT_LITERAL = re.compile(
    r"""^(?:\$|<|\{\{|[A-Za-z_][\w.]*[(\[]|(?:os\.environ|process\.env)\b|"""
    r"""(?:none|null|nil|true|false|undefined|str|string)\b[);]*$)""",
    re.IGNORECASE | re.ASCII)


def is_env_file(name):
    name = os.path.basename(name).lower()
    if name.endswith((".example", ".sample", ".template")):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def scrub(text):
    """Mask tokens that appear in names or paths, and escape control characters."""
    for _, pattern in TOKEN_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + "****", text)
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256
                   else "\\u%04x" % ord(c) for c in text)


def scan_text(text, filename="pasted.txt"):
    """Return findings for one file's text. Previews are built only from safe parts."""
    findings = []
    shown = scrub(filename)

    def add(line, kind, preview):
        findings.append({"file": shown, "line": line, "type": kind, "preview": preview})

    env = is_env_file(filename)
    if env:
        add(1, "env_file", "environment file (contents hidden)")
    in_key = False
    quote = None  # open quote of a multi-line .env value
    lines = text.lstrip("\ufeff").split("\n")
    for number, line in enumerate(lines, 1):
        line = line.rstrip("\r")
        specific = False
        for kind, pattern in TOKEN_PATTERNS:
            for match in pattern.finditer(line):
                add(number, kind, match.group(1) + "****")
                specific = True
        begins = KEY_BEGIN.search(line)
        if begins:
            add(number, "private_key", "-----BEGIN PRIVATE KEY----- ****")
            specific = True

        # Never read names out of key material or continuation lines.
        in_key = in_key and bool(KEY_MATERIAL.match(line))
        continuation = in_key or quote is not None
        if begins:
            in_key = True
        if quote is not None:
            if quote in line:
                quote = None
            continue

        variable = ENV_LINE.match(line) if env and not continuation else None
        if variable:
            value = variable.group(2).strip()
            if (value[:1] in ('"', "'") and value.count(value[0]) == 1
                    and any(value[0] in later for later in lines[number:])):
                quote = value[0]
        if continuation or specific:
            continue

        matched = False
        for match in ASSIGNMENT.finditer(line):
            name, value = match.group(1), match.group(2)
            if value[0] not in "\"'" and NOT_LITERAL.match(value):
                continue
            if "tokens" in name.lower() and value.strip("\"',;)").isdigit():
                continue
            add(number, "credential_assignment", scrub(name) + " = ****")
            matched = True
        if variable and not matched:
            if variable.group(2).strip() not in ("", '""', "''", "="):
                add(number, "env_variable", scrub(variable.group(1)) + " = ****")
    return findings


def scan_directory(root):
    """Return (findings, skipped). Symlinks are not followed."""
    findings, skipped = [], []

    def skip(path, reason):
        skipped.append({"file": scrub(os.path.relpath(path, root)), "reason": reason})

    def walk_error(error):
        skip(error.filename, "unreadable directory")

    for folder, dirs, files in os.walk(root, onerror=walk_error):
        for name in dirs:
            path = os.path.join(folder, name)
            if os.path.islink(path) and name not in SKIP_DIRS:
                skip(path, "symlink")
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(folder, name)
            relative = os.path.relpath(path, root)
            try:
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    reason = "symlink"
                elif not stat.S_ISREG(info.st_mode):
                    reason = "not a regular file"
                elif info.st_size > MAX_BYTES:
                    reason = "larger than 1MB"
                else:
                    with open(path, "rb") as handle:
                        data = handle.read(MAX_BYTES + 1)
                    reason = "binary" if b"\0" in data else None
            except OSError:
                reason = "unreadable"
            if reason:
                skip(path, reason)
                if is_env_file(name):
                    findings.append({"file": scrub(relative), "line": 1, "type": "env_file",
                                     "preview": "environment file (not scanned: %s)" % reason})
            else:
                findings += scan_text(data.decode("utf-8", "replace"), relative)
    return findings, skipped


def format_report(findings, skipped):
    lines = []
    if findings:
        lines.append("ROTATION CHECKLIST: %d finding(s)" % len(findings))
        for kind, (title, advice) in TYPES.items():
            group = [f for f in findings if f["type"] == kind]
            if not group:
                continue
            lines += ["", "%s (%d)" % (title, len(group)), "  -> " + advice]
            lines += ["  [ ] %s:%d  %s" % (f["file"], f["line"], f["preview"]) for f in group]
    else:
        lines.append("No likely secrets found in the files scanned. This does not prove there are none.")
    if skipped:
        lines += ["", "NOT SCANNED (%d), check by hand:" % len(skipped)]
        lines += ["  %s (%s)" % (s["file"], s["reason"]) for s in skipped]
    lines += ["", ".git (including history) and node_modules are always excluded."]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sandbox-secret-audit", description=__doc__)
    parser.add_argument("directory", nargs="?", default=".")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.directory):
        parser.error("not a directory")  # exit status 2
    findings, skipped = scan_directory(args.directory)
    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings, "skipped": skipped,
                          "excluded_dirs": sorted(SKIP_DIRS)}, indent=2))
    else:
        print(format_report(findings, skipped))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
