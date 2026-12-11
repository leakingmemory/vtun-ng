#!/bin/sh
#
# Check that the tree is ready to be released as the given version:
#  - Cargo.toml, Cargo.lock, snap/snapcraft.yaml and flatpak/flatpak.json
#    all carry that version
#  - the tag v<version> does not exist yet
#  - the version is newer than the latest v* tag
#
# Usage: release/check-release.sh <version>      e.g. release/check-release.sh 3.1.3
#
# Tags are read from the local repository, so fetch them first
# (git fetch --tags).

version=$1
failed=0

error() {
  if [ -n "$GITHUB_ACTIONS" ]; then
    echo "::error::$1"
  else
    echo "error: $1" >&2
  fi
  failed=1
}

if [ -z "$version" ]; then
  echo "Usage: $0 <version>" >&2
  exit 2
fi

if ! echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  error "Version '$version' is not of the form X.Y.Z"
  exit 1
fi

cargo_version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
lock_version=$(awk -F'"' '/^name = "vtun-ng"$/ { getline; print $2; exit }' Cargo.lock)
snap_version=$(sed -n "s/^version: *['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\} *$/\1/p" snap/snapcraft.yaml | head -n 1)
flatpak_version=$(sed -n 's/^  "version": *"\(.*\)",\{0,1\} *$/\1/p' flatpak/flatpak.json | head -n 1)

check() {
  if [ "$2" != "$version" ]; then
    error "$1 has version '$2', expected '$version'"
  else
    echo "$1: $2"
  fi
}

check Cargo.toml "$cargo_version"
check Cargo.lock "$lock_version"
check snap/snapcraft.yaml "$snap_version"
check flatpak/flatpak.json "$flatpak_version"

if git rev-parse -q --verify "refs/tags/v$version" > /dev/null; then
  error "Tag v$version already exists"
fi

latest=$(git tag -l 'v*' | sed 's/^v//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1)
if [ -n "$latest" ]; then
  newest=$(printf '%s\n%s\n' "$latest" "$version" | sort -V | tail -n 1)
  if [ "$latest" = "$version" ] || [ "$newest" != "$version" ]; then
    error "Version $version is not newer than the latest release v$latest"
  else
    echo "Latest release: v$latest"
  fi
fi

if [ $failed -ne 0 ]; then
  exit 1
fi
echo "Ready to release $version"
