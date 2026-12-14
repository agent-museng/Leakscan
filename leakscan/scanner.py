"""Core scanning logic for leakscan.

The scanner is deliberately dependency-free (standard library only) so it can
run anywhere Python 3.9+ runs: a laptop, a pre-commit hook, or CI.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path

# (rule name, compiled pattern). Patterns are anchored to well-known token
# shapes so false positives stay low; the generic rule only fires on quoted
# assignments with a long, non-placeholder value.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github-fine-grained-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("openai-api-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-secret-key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "generic-secret-assignment",
        re.compile(
            r"""(?ix)
            \b(?:api[_-]?key|secret|password|passwd|token|auth[_-]?key)\b
            \s*[:=]\s*
            ["'](?P<value>[^"'\s]{12,})["']
            """
        ),
    ),
]

PLACEHOLDER_HINTS = (
    "example",
    "changeme",
    "change-me",
    "placeholder",
    "your-",
    "your_",
    "xxxx",
    "todo",
    "dummy",
    "sample",
    "redacted",
    "<",
    "${",
    "{{",
    "os.environ",
    "process.env",
)

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".tox",
}

MAX_FILE_BYTES = 1_000_000


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    preview: str  # redacted: first 4 chars + "***"

    def to_dict(self) -> dict:
        return asdict(self)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def _redact(value: str) -> str:
    return value[:4] + "***" if len(value) > 4 else "***"


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    """Scan one text blob and return findings with 1-based line numbers."""
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "leakscan:ignore" in line:
            continue
        for rule, pattern in RULES:
            for match in pattern.finditer(line):
                value = match.groupdict().get("value") or match.group(0)
                if rule == "generic-secret-assignment" and _is_placeholder(value):
                    continue
                findings.append(
                    Finding(path=path, line=lineno, rule=rule, preview=_redact(value))
                )
    return findings


def _load_ignore(root: Path) -> list[str]:
    ignore_file = root / ".leakscanignore"
    if not ignore_file.is_file():
        return []
    patterns = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan_path(root: str | os.PathLike) -> list[Finding]:
    """Scan a file or directory tree recursively."""
    root = Path(root)
    if root.is_file():
        return _scan_file(root, root.name)
    if not root.is_dir():
        raise FileNotFoundError(f"no such file or directory: {root}")

    ignore = _load_ignore(root)
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) for pat in ignore):
                continue
            findings.extend(_scan_file(full, rel))
    return findings


def _scan_file(full: Path, display: str) -> list[Finding]:
    try:
        if full.stat().st_size > MAX_FILE_BYTES:
            return []
        data = full.read_bytes()
    except OSError:
        return []
    if _is_binary(data):
        return []
    return scan_text(data.decode("utf-8", errors="ignore"), path=display)
