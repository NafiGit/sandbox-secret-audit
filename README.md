# sandbox-secret-audit

After a coding-agent sandbox breach, list what was in the shared workspace that may need rotating. Reports file, line, type and a redacted preview. Secret values are never printed.

Python 3.8+, standard library only, no network calls.

## Usage

```sh
python3 sandbox_secret_audit.py /path/to/workspace
python3 sandbox_secret_audit.py /path/to/workspace --json > audit.json
```

Exit code: `0` no findings, `1` findings, `2` usage error (for example, not a directory).

Run it on a copy of the workspace as it was when you shared it, if you have one. Files deleted since then cannot be found.

Example output:

```
ROTATION CHECKLIST: 2 finding(s)

GitHub tokens (1)
  -> Revoke in GitHub Settings > Developer settings ...
  [ ] deploy.sh:4  ghp_****

.env files (1)
  -> Treat the whole file as exposed. ...
  [ ] .env:1  environment file (contents hidden)
```

## What it detects

| Type | Rule |
|---|---|
| `aws_access_key_id` | `AKIA` / `ASIA` + 16 characters |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` |
| `credential_assignment` | names containing `api_key`, `apikey`, `secret`, `password`, `passwd`, `token` with a value of 4+ characters |
| `private_key` | PEM / PGP private key headers |
| `env_file`, `env_variable` | `.env`, `.env.*`, `*.env` and their non-empty variables (not `.example`, `.sample`, `.template`) |

## What it does not cover

A clean result does not mean nothing leaked.

- **Git history.** `.git` is skipped, so secrets that were committed and later removed are missed. Check history with a history-aware scanner.
- `node_modules`, binary files (including UTF-16 text), files over 1MB and symlinks. Apart from `node_modules`, these are listed under "NOT SCANNED".
- Secrets with no recognised prefix or name, such as a password inside a URL in an ordinary source file, or values split over several lines.
- Secrets outside the directory: the sandbox's environment variables, `~/.aws`, `~/.ssh`, git credential helpers, logged-in CLIs. Rotate those too if the sandbox could reach them.

Expect some false positives (for example `token_url = "https://..."`).

## Browser demo

Open `index.html`. Paste text or click **Load demo data** (fake values only). It runs the same rules locally; a Content Security Policy blocks network requests. It checks one pasted text, not a directory. Avoid pasting live secrets into any web page you have not reviewed.

## Tests

```sh
python3 -m unittest -v
```

The browser/Python parity test needs `node` and is skipped without it.

## Screenshots

![Demo page before scanning, empty paste box](screenshots/demo-empty.png)

![Demo page after loading labelled demo data, showing a rotation checklist with 8 findings](screenshots/demo-findings.png)

Demo data only in both screenshots. The values shown are made up and do not work.
