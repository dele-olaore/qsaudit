#!/bin/sh
# Builds dist/crypto-exposure-audit-<version>.zip: the skill folder as skill
# marketplaces and agents take it (SKILL.md at the top level of the folder),
# with LICENSE and NOTICE copied in, because Apache-2.0 needs them to travel
# with any copy.
#
#   tools/package-skill.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
name=crypto-exposure-audit
version=$(sed -n 's/^  qsaudit-version: "\(.*\)"$/\1/p' "$root/skills/$name/SKILL.md")
[ -n "$version" ] || { echo "no qsaudit-version in SKILL.md metadata" >&2; exit 1; }
grep -q "^VERSION=$version\$" "$root/skills/$name/scripts/install.sh" \
  || { echo "install.sh isn't pinned to $version: run tools/pin-skill.sh $version" >&2; exit 1; }
grep -q "^\$Version = '$version'\$" "$root/skills/$name/scripts/install.ps1" \
  || { echo "install.ps1 isn't pinned to $version: run tools/pin-skill.sh $version" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$root/skills/$name" "$work/$name"
cp "$root/LICENSE" "$root/NOTICE" "$work/$name/"
find "$work/$name" -name '.DS_Store' -delete
mkdir -p "$root/dist"
out="$root/dist/$name-$version.zip"
rm -f "$out"
(cd "$work" && zip -qrX "$out" "$name")
echo "$out"
