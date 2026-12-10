#!/usr/bin/env bash
# Prints the version in [workspace.package] of the Cargo.toml given, which
# names the release the Action downloads. The release workflow checks that
# it reads the same version as Cargo.
set -euo pipefail

manifest=${1:?usage: version.sh path/to/Cargo.toml}
# The first `version = "..."` under [workspace.package]; a CR at the end of
# a line, from a checkout on Windows, goes with what follows the quote.
version=$(awk '
    /^\[workspace\.package\]/ { inside = 1; next }
    /^\[/ { inside = 0 }
    inside && /^version[ \t]*=[ \t]*"/ {
        sub(/^version[ \t]*=[ \t]*"/, "")
        sub(/".*/, "")
        print
        exit
    }
' "$manifest")

# A release name only: it becomes part of a file name and a download.
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "no release version under [workspace.package] in $manifest" >&2
    exit 1
fi
echo "$version"
