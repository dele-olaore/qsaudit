#!/bin/sh
# Pins the skill's install scripts to a published release: rewrites the version
# and the SHA-256 sums in skills/crypto-exposure-audit/scripts/install.{sh,ps1}
# from that release's SHA256SUMS, and the version in SKILL.md's metadata.
#
#   tools/pin-skill.sh v0.2.0
#
# Run it after the release workflow has published the tag, check the diff, and
# commit. The sums then live in the repo, so a later change to the release
# files can't change what the skill installs.
set -eu
tag=${1:?usage: tools/pin-skill.sh vX.Y.Z}
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "not a release tag: $tag" >&2; exit 2 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
skill="$root/skills/crypto-exposure-audit"
sums=$(curl -fsSL "https://github.com/dele-olaore/qsaudit/releases/download/$tag/SHA256SUMS")
for asset in qsaudit-darwin-amd64 qsaudit-darwin-arm64 qsaudit-linux-amd64 qsaudit-linux-arm64 qsaudit-windows-amd64.exe; do
  printf '%s\n' "$sums" | grep -q "  $asset\$" || { echo "$tag has no $asset" >&2; exit 1; }
done
win=$(printf '%s\n' "$sums" | awk '$2 == "qsaudit-windows-amd64.exe" { print $1 }')

python3 - "$skill" "$tag" "$win" "$sums" <<'PY'
import re, sys
skill, tag, win, sums = sys.argv[1:5]
def edit(path, fn):
    with open(path) as f: s = f.read()
    t = fn(s)
    if t == s: sys.exit(f"nothing changed in {path}")
    with open(path, "w") as f: f.write(t)
body = "\n".join(l for l in sums.strip().splitlines() if l.strip()) + "\n"
edit(f"{skill}/scripts/install.sh", lambda s: re.sub(r"(?m)^VERSION=.*$", f"VERSION={tag}",
     re.sub(r"(?s)SUMS='\n.*?'\n", lambda _: f"SUMS='\n{body}'\n", s)))
edit(f"{skill}/scripts/install.ps1", lambda s: re.sub(r"(?m)^\$Version = '.*'$", f"$Version = '{tag}'",
     re.sub(r"(?m)^\$Sha256 = '.*'$", f"$Sha256 = '{win}'", s)))
edit(f"{skill}/SKILL.md", lambda s: re.sub(r'(?m)^(  qsaudit-version: )".*"$', rf'\1"{tag}"', s))
PY
echo "pinned to $tag; review with: git diff -- skills/" >&2
