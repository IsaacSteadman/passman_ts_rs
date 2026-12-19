#!/usr/bin/env -S python3 -I
"""Recover a deployment offline, on a trusted machine with encrypted storage."""
import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path, help="verified passman_ts_rs executable")
parser.add_argument("personal", type=Path, help="personal .passman recovery copy")
parser.add_argument("archive", type=Path, help="deployment .pmbackup archive")
parser.add_argument("output", type=Path, help="new plaintext .tar.zst file")
args = parser.parse_args()
if args.personal.stat().st_size > 20 * 1024 * 1024:
    parser.error("personal backup too large")
mode = json.loads(args.personal.read_bytes())["mode"]
username = input("Original username: ") if mode == "account" else ""
password = getpass.getpass("Master password: " if mode == "account" else "Backup password: ")
with tempfile.NamedTemporaryFile(dir=args.output.parent) as out:
    subprocess.run([args.binary.resolve(), "--recover", args.personal, args.archive],
                   input=json.dumps([username, password]).encode(), stdout=out, check=True)
    os.fsync(out.fileno())
    subprocess.run(["zstd", "-qt", out.name], check=True)
    os.link(out.name, args.output)
print("Verified and decrypted. Inspect the archive before restoring it.")
