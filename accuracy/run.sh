#!/usr/bin/env bash
# Clones each project named at the commit projects.tsv gives, and scans it
# with the Shorline binary given:
#
#   run.sh BINARY CLONES OUT PROJECT...
#
# The clone goes to CLONES/NAME. The scan writes NAME.sarif, NAME.cdx.json,
# NAME.md and NAME.log to OUT; the binary's version goes to OUT/version.txt
# and its SHA-256 to OUT/binary.sha256.
# A clone already in CLONES/NAME is used if it is at the commit and has no
# changes; at any other commit, or with changes, it stops the run. So does
# an OUT that holds scans of another binary, which the results could
# otherwise credit to this one. A clone that a failed fetch or checkout
# left with no commit is fetched and checked out again.
set -euo pipefail

if [ $# -lt 4 ]; then
    echo "usage: run.sh BINARY CLONES OUT PROJECT..." >&2
    exit 2
fi
binary=$1
# A name with no slash would be hashed from this folder but run from PATH.
case $binary in
    */* | *\\*) ;;
    *) binary=./$binary ;;
esac
clones=$2
out=$3
shift 3
projects=$(cd "$(dirname "$0")" && pwd)/projects.tsv

mkdir -p "$clones" "$out"
# Read from standard input: given a file name with a backslash, as on
# Windows, sha256sum starts its line with a backslash.
if command -v sha256sum >/dev/null; then
    hash=$(sha256sum <"$binary" | cut -d ' ' -f 1)
else
    hash=$(shasum -a 256 <"$binary" | cut -d ' ' -f 1)
fi
# Run first, so a file that is not the binary leaves nothing in OUT.
version=$("$binary" --version)
if [ -e "$out/binary.sha256" ] && [ "$(cat "$out/binary.sha256")" != "$hash" ]; then
    echo "$out holds scans of another binary; scan into a new folder" >&2
    exit 1
fi
echo "$hash" >"$out/binary.sha256"
printf '%s\n' "$version" >"$out/version.txt"

for name in "$@"; do
    # The url and commit fields of the project's line.
    fields=$(awk -F '\t' -v name="$name" '!/^#/ && $1 == name { print $3 " " $4 }' "$projects")
    if [ -z "$fields" ]; then
        echo "$name is not in $projects" >&2
        exit 2
    fi
    if [ "$(printf '%s\n' "$fields" | wc -l)" -ne 1 ]; then
        echo "$name is in $projects more than once" >&2
        exit 2
    fi
    url=${fields%% *}
    commit=${fields#* }
    dir=$clones/$name
    if [ ! -e "$dir" ]; then
        git init -q "$dir"
        git -C "$dir" remote add origin "$url"
        # Git for Windows otherwise fails on a path over 260 characters.
        git -C "$dir" config core.longpaths true
    fi
    if ! git -C "$dir" rev-parse -q --verify HEAD >/dev/null; then
        # GitHub serves a commit by its id, so only that commit is downloaded.
        git -C "$dir" fetch -q --depth 1 "$url" "$commit"
        # Forced: a checkout that failed partway left files, and the clone
        # has no commit of its own to lose.
        git -C "$dir" checkout -q -f --detach FETCH_HEAD
    fi
    head=$(git -C "$dir" rev-parse HEAD)
    if [ "$head" != "$commit" ]; then
        echo "$dir is at $head, not $commit" >&2
        exit 1
    fi
    if [ -n "$(git -C "$dir" status --porcelain)" ]; then
        echo "$dir has changes" >&2
        exit 1
    fi
    echo "scanning $name at $commit" >&2
    status=0
    # The table on standard output is also in the Markdown file.
    "$binary" scan "$dir" --cbom "$out/$name.cdx.json" --sarif "$out/$name.sarif" \
        --markdown "$out/$name.md" >/dev/null 2>"$out/$name.log" || status=$?
    if [ "$status" != 0 ]; then
        echo "the scan of $name exited with $status; see $out/$name.log" >&2
        exit 1
    fi
done
