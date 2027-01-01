#!/usr/bin/env python3
"""Scan release inputs without printing any matched secret material."""
import fnmatch
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
ARMOR = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE" rb" KEY(?: BLOCK)?-----")
KEY_BYTES = re.compile(rb"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]")
SECRET_NAMES = ("*.sec.asc", "*.secret.asc", "wallet.json", "*.keypair.json", "*-keypair.json")


def inspect(path):
    name = path.name.lower()
    if any(fnmatch.fnmatchcase(name, pattern) for pattern in SECRET_NAMES):
        return "secret filename"
    if name.startswith(".env") and name != ".env.example":
        return "environment file"
    if path.is_symlink():
        return "unexpected symbolic link"
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", errors="replace").encode()
    if ARMOR.search(data):
        return "private key armor"
    for match in KEY_BYTES.finditer(data):
        if all(int(value) < 256 for value in match[0][1:-1].split(b",")):
            return "possible 64-byte Solana keypair JSON"
    return None


def main():
    candidates = set()
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != ".git" and not (Path(folder) == ROOT and d == "target")]
        candidates.update(Path(folder) / name for name in names if name != ".git")
    if (ROOT / ".git").exists():
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        candidates.update(ROOT / os.fsdecode(name) for name in tracked.split(b"\0") if name)
    findings = 0
    scanned = 0
    for path in sorted(candidates):
        if not path.exists() and not path.is_symlink():
            continue
        scanned += 1
        issue = inspect(path)
        if issue:
            print(f"{path.relative_to(ROOT)}: {issue}")
            findings += 1
    print(f"Release tree scan: {scanned} files, {findings} findings (excludes .git history and ignored target output).")
    return bool(findings)


if __name__ == "__main__":
    sys.exit(main())
