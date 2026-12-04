#!/bin/sh
# Installs the qsaudit release this skill is pinned to, on Linux or macOS, and
# prints the path of the binary (the only thing written to stdout).
#
#   QS=$(sh scripts/install.sh) && "$QS" version
#
# - Uses a qsaudit already on PATH (or at $QSAUDIT_BIN) if it is this version,
#   so it works offline once installed.
# - Otherwise downloads the release binary from GitHub and checks it against the
#   SHA-256 written below. The sums are pinned here, not fetched, so a changed
#   release can't slip through. Nothing is installed if a sum doesn't match.
# - Installs into $QSAUDIT_DIR (default: a qsaudit-<version> folder in the temp
#   directory), never into the current folder or a system path.
# Windows: use install.ps1.
set -eu

VERSION=v0.1.1
# SHA-256 of each release binary. tools/pin-skill.sh rewrites VERSION and these.
SUMS='
87199e1aab08042943b366106f630b33bc4d4bd3a76888bde6ea757a812ec2b0  qsaudit-darwin-amd64
44a45d69b459603d66e76365583685f96fa94ee65ab726fe985dbd20fa27bdbc  qsaudit-darwin-arm64
ddf61ae18e0c761050d80ec3ca8cc69871327b913d65cf18a2e2eb79706a855b  qsaudit-linux-amd64
39867ce9d8f3cd09f97c2b72f2efbe8a3269e42a9754ca5e84d11659fdb09a39  qsaudit-linux-arm64
b919b7a763d1d5dcb24b1b54429bbf57a3bdfeed61daf13939e1966abf9ffd48  qsaudit-windows-amd64.exe
'

say() { echo "qsaudit install: $*" >&2; }
fail() { say "$*"; exit 1; }

# The right version already available? Then use it.
for candidate in "${QSAUDIT_BIN:-}" "$(command -v qsaudit 2>/dev/null || true)"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] \
     && "$candidate" version 2>/dev/null | grep -qx "qsaudit $VERSION"; then
    echo "$candidate"
    exit 0
  fi
done

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s): on Windows run scripts/install.ps1 in PowerShell" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m): build from source with Go 1.22+ (see the skill's README)" ;;
esac
asset="qsaudit-$os-$arch"
want=$(printf '%s\n' "$SUMS" | awk -v a="$asset" '$2 == a { print $1 }')
[ -n "$want" ] || fail "no pinned checksum for $asset"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{ print $NF }'
  else fail "no sha256sum, shasum or openssl to check the download with"
  fi
}

dir=${QSAUDIT_DIR:-${TMPDIR:-/tmp}/qsaudit-$VERSION}
dir=${dir%/}
bin="$dir/qsaudit"
if [ -x "$bin" ] && [ "$(sha256 "$bin")" = "$want" ]; then
  echo "$bin"
  exit 0
fi
mkdir -p "$dir"

url="https://github.com/dele-olaore/qsaudit/releases/download/$VERSION/$asset"
tmp="$dir/.download.$$"
trap 'rm -f "$tmp"' EXIT
say "downloading $asset $VERSION"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --retry 2 -o "$tmp" "$url" || fail "download failed: $url (no network? install qsaudit $VERSION yourself and set QSAUDIT_BIN)"
elif command -v wget >/dev/null 2>&1; then
  wget -q -O "$tmp" "$url" || fail "download failed: $url (no network? install qsaudit $VERSION yourself and set QSAUDIT_BIN)"
else
  fail "no curl or wget to download with"
fi

got=$(sha256 "$tmp")
[ "$got" = "$want" ] || fail "checksum mismatch for $asset: expected $want, got $got. Not installed."
chmod 755 "$tmp"
mv "$tmp" "$bin"
say "installed $bin"
echo "$bin"
