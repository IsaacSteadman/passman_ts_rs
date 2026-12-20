#!/usr/bin/env -S python3 -I
"""Pre-publication check of reachable Git history. Reports locations, never matching values."""
import re
import subprocess
import sys

patterns = {
    "PGP private key": rb"-----BEGIN PGP PRIVATE KEY BLOCK-----[ \t]*\r?\n",
    "private key": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\\nr]*[A-Za-z0-9+/]{24}",
    "cloud credential": rb"(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{34,}|github_pat_[a-zA-Z0-9_]{60,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[a-zA-Z0-9-]{20,})",
    "embedded credential": rb"https?://[^/\s:@]+:[^/\s@]{6,}@",
    "secret setting": rb"""(?i)(?:serveraccesspassword|client_secret|writersecret|readersecret|storepassword|keypassword|api[_-]?key|access_token)["']?\s*[:=]\s*["'][^"'\s]{12,}["']""",
}
checks = {name: re.compile(p) for name, p in patterns.items()}
paths = re.compile(rb"(?i)(?:^|/)(?:server_data/|\.env(?:$|\.)|keystore.properties$|config.json$|policies.json$|deploy.json$|[^/]+\.(?:passman|pmbackup|jks|p12|pfx|seed|key)$)")
objects = subprocess.check_output(["git", "rev-list", "--objects", "--all"]).splitlines()
found = checked = 0
with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as git:
    for entry in objects:
        oid, _, path = entry.partition(b" ")
        git.stdin.write(oid + b"\n")
        git.stdin.flush()
        header = git.stdout.readline().split()
        if len(header) != 3:
            sys.exit(f"Incomplete history at {oid.decode()}. Fetch missing objects before publication.")
        _, kind, size = header
        content = git.stdout.read(int(size))
        git.stdout.read(1)
        if kind not in (b"blob", b"commit", b"tag"):
            continue
        checked += 1
        flags = [k for k, p in checks.items() if p.search(content)]
        if paths.search(path):
            flags.append("sensitive path")
        if flags:
            found += 1
            print(oid[:12].decode(), path.decode(errors="replace"), ", ".join(flags))
    git.stdin.close()
    if git.wait():
        raise RuntimeError("git cat-file failed")
print(f"Scanned {checked} objects. Review {found} flagged objects before publication.")
sys.exit(int(found != 0))
