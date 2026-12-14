# leakscan

Find leaked secrets in a source tree before you push. Dependency-free
(Python 3.9+ standard library only), so it runs on a laptop, in a
pre-commit hook, or in CI without installing anything.

## Usage

```bash
python -m leakscan .            # scan the current directory
python -m leakscan src/app.py   # scan one file
python -m leakscan . --json     # machine-readable output for CI
```

Exit codes: `0` clean, `1` findings, `2` error. That makes it a one-line
CI gate:

```yaml
- run: python -m leakscan .
```

Findings are printed with file, line, rule name, and a redacted preview
(first 4 characters only), so the report itself never contains the secret:

```text
config.py:12: aws-access-key-id (AKIA***)
```

If a secret is found, rotate it. Deleting the line does not un-leak a
credential that already reached a remote or a log.

## What it detects

- AWS access key IDs (`AKIA...` / `ASIA...`)
- GitHub tokens (`ghp_...`, `github_pat_...`, and friends)
- OpenAI API keys, Google API keys, Slack tokens, Stripe secret keys
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- JWTs
- Generic quoted assignments like `password = "..."` with a long,
  non-placeholder value

Placeholders (`changeme`, `your-api-key`, `${ENV_VAR}`, ...) are ignored.
Binary files, files over 1 MB, and `.git` / `node_modules` / `vendor` /
virtualenv directories are skipped.

## Suppressing a finding

- Add `leakscan:ignore` on the same line for a known-safe fixture.
- Or list paths in a `.leakscanignore` file at the scan root, one glob
  per line.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
