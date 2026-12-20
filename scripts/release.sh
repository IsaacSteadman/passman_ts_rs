#!/usr/bin/env bash
# Builds a release bundle for deploy/passman-deploy:
# target/bundles/passman-ts-rs-<commit>/ with the server (bin/), the web app
# (dist/), the deploy tool and templates (deploy/) and RELEASE (the commit),
# and points target/bundles/latest at it. Run as a normal user (not through
# npm: its `npm ci` replaces node_modules); it ends by printing what to run as
# root to deploy it:
#   sudo passman-deploy deploy staging <repo>/target/bundles/latest
set -euo pipefail
cd "$(dirname "$0")/.."

allow_dirty=0
if [ "${1:-}" = "--allow-dirty" ]; then allow_dirty=1; fi
commit=$(git rev-parse --short=12 HEAD)
if [ -n "$(git status --porcelain)" ]; then
  if [ "$allow_dirty" = 0 ]; then
    echo "There are uncommitted changes: commit them, or pass --allow-dirty (for trying things out)." >&2
    exit 1
  fi
  commit="$commit-dirty"
fi

if [ -f "$HOME/.cargo/env" ]; then source "$HOME/.cargo/env"; fi
# (does nothing if the patched crates are up to date)
./scripts/patch-crates.sh

echo "--- Building the server ---"
cargo build --release --locked --bin passman_ts_rs --bin passman-release

echo "--- Building the web app ---"
npm ci --no-audit --no-fund
rm -rf dist .parcel-cache
npm run build

out="target/bundles/passman-ts-rs-$commit"
echo "--- Assembling $out ---"
rm -rf "$out"
mkdir -p "$out/bin" "$out/deploy"
cp target/release/passman_ts_rs "$out/bin/"
cp -r dist "$out/dist"
cp scripts/recover.py "$out/"
cp deploy/passman-deploy deploy/onedrive.py deploy/README.md deploy/deploy.example.json "$out/deploy/"
cp -r deploy/templates "$out/deploy/templates"
{
  echo "commit=$commit"
  echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out/RELEASE"
# nothing in a bundle should be writable by others, nor be a link
chmod -R go-w "$out"
if [ -n "$(find "$out" ! -type f ! -type d)" ]; then
  echo "The bundle has something other than files and directories." >&2
  exit 1
fi
# target/bundles/latest: the newest bundle, so deploying it needs no commit
# typed (passman-deploy follows the link once, then copies what it points at)
ln -s "passman-ts-rs-$commit" target/bundles/.latest.tmp
mv -T target/bundles/.latest.tmp target/bundles/latest
echo "$PWD/$out"
# (last, so it's what's left on the screen)
if [[ "$commit" == *-dirty ]]; then
  echo "Dirty test build only. Commit and rebuild before signing." >&2
  exit 0
fi
cat >&2 <<EOT

Built unsigned $commit. Add any signed APK and extension files first.
Sign offline with the independently trusted verifier:
  passman-release sign /offline/owner.seed $PWD/$out
Follow docs/release-trust.md to verify the protected copy before deploying:

  passman-deploy deploy staging /root/verified-release

then, once staging looks right:

  passman-deploy promote
EOT
