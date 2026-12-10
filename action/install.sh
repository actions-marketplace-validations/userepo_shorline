#!/usr/bin/env bash
# The Action's first step: puts a Shorline binary on the runner and writes
# its path to the step's outputs as `binary`.
#
# With INPUT_BINARY set, that file is used as it is. Otherwise the release
# archive for this runner is downloaded, of the version in the Action's own
# Cargo.toml, so an Action pinned by commit downloads one version. The
# archive is checked against the release's SHA256SUMS before it is
# unpacked. The sums come from the same release: they show a damaged
# download, not a replaced release.
#
# Inputs come as environment variables, never pasted into the script.
set -euo pipefail

fail() {
    echo "::error title=Shorline::$1"
    exit 1
}

# A value with a line break could add lines of its own to GITHUB_OUTPUT.
one_line() {
    case $1 in
    *$'\n'* | *$'\r'*) fail "$2 must be one line" ;;
    esac
}

windows=false
if [ "$RUNNER_OS" = Windows ]; then
    windows=true
fi

# A path as a program other than bash takes it.
native() {
    if $windows; then
        cygpath -w "$1"
    else
        printf '%s\n' "$1"
    fi
}

if [ -n "${INPUT_BINARY:-}" ]; then
    one_line "$INPUT_BINARY" binary
    binary=$INPUT_BINARY
    if $windows; then
        binary=$(cygpath -u "$binary")
    fi
    if [ ! -f "$binary" ]; then
        fail "binary: no file at that path"
    fi
    # The whole path: bash looks a bare name up in PATH, not in the
    # working directory. With CDPATH set, cd would print the directory
    # too.
    binary="$(CDPATH='' cd -- "$(dirname -- "$binary")" >/dev/null && pwd)/$(basename -- "$binary")"
    echo "binary=$(native "$binary")" >>"$GITHUB_OUTPUT"
    exit 0
fi

case "$RUNNER_OS/$RUNNER_ARCH" in
Linux/X64) target=x86_64-unknown-linux-musl ;;
Linux/ARM64) target=aarch64-unknown-linux-musl ;;
macOS/ARM64) target=aarch64-apple-darwin ;;
Windows/X64) target=x86_64-pc-windows-msvc ;;
*) fail "Shorline has no release for $RUNNER_OS on $RUNNER_ARCH; build it from source and give its path as the binary input" ;;
esac

version=$(bash "$GITHUB_ACTION_PATH/action/version.sh" "$GITHUB_ACTION_PATH/Cargo.toml")
name="shorline-$version-$target"
if $windows; then
    archive="$name.zip"
    exe=.exe
    temp=$(cygpath -u "$RUNNER_TEMP")
else
    archive="$name.tar.gz"
    exe=
    temp=$RUNNER_TEMP
fi
dir=$(mktemp -d "$temp/shorline-bin.XXXXXX")

# gh is on GitHub's runners. With a token that can read this repository,
# it downloads while the repository is private too. The host is named, so
# a GH_HOST that points elsewhere, as on GitHub Enterprise Server, does
# not send the request there.
gh release download "v$version" --repo github.com/userepo/shorline \
    --pattern "$archive" --pattern SHA256SUMS --dir "$(native "$dir")"

# sha256sum writes `<hash>  <name>`, or `<hash> *<name>` in binary mode.
expected=$(tr -d '\r' <"$dir/SHA256SUMS" |
    awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }')
if [ "$(printf '%s' "$expected" | grep -c '^[0-9a-f]\{64\}$')" != 1 ]; then
    fail "SHA256SUMS of v$version has no single line for $archive"
fi
if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$dir/$archive")
else
    actual=$(shasum -a 256 "$dir/$archive")
fi
actual=${actual%% *}
if [ "$actual" != "$expected" ]; then
    fail "$archive does not match its SHA-256 in SHA256SUMS"
fi

if $windows; then
    # Windows' own tar reads zip files; Git Bash's GNU tar comes first in
    # PATH and does not.
    "$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$(native "$dir/$archive")" -C "$(native "$dir")"
else
    tar -xzf "$dir/$archive" -C "$dir"
fi

binary="$dir/$name/shorline$exe"
if [ ! -f "$binary" ]; then
    fail "$archive holds no $name/shorline$exe"
fi
"$binary" --version
echo "binary=$(native "$binary")" >>"$GITHUB_OUTPUT"
