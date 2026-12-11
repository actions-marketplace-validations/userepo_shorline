#!/usr/bin/env bash
# The Action's scan: writes the CBOM, the SARIF file and the job summary,
# and leaves the gate to the Action's last step, so the SARIF file is
# uploaded first. Exit code 1 from Shorline, the gate failing, passes this
# step; an error fails it.
#
# Inputs come as environment variables, never pasted into the script.
set -euo pipefail

fail() {
    echo "::error title=Shorline::$1"
    exit 1
}

case "${INPUT_FAIL_ON_SKIPPED:-false}" in
true | false) ;;
*) fail "fail-on-skipped must be true or false" ;;
esac
case "${INPUT_CODE_SCANNING:-false}" in
true | false) ;;
*) fail "code-scanning must be true or false" ;;
esac

windows=false
if [ "$RUNNER_OS" = Windows ]; then
    windows=true
fi

# A path as Shorline takes it.
native() {
    if $windows; then
        cygpath -w "$1"
    else
        printf '%s\n' "$1"
    fi
}

if $windows; then
    temp=$(cygpath -u "$RUNNER_TEMP")
    # bash runs a program by a POSIX path.
    SHORLINE=$(cygpath -u "$SHORLINE")
else
    temp=$RUNNER_TEMP
fi
# A directory of its own, so a second scan in the job keeps the first one's
# files.
out=$(mktemp -d "$temp/shorline.XXXXXX")
cbom=$(native "$out/shorline.cdx.json")
sarif=$(native "$out/shorline.sarif")
summary=$(native "$out/summary.md")

args=(scan --cbom "$cbom" --sarif "$sarif" --markdown "$summary")
if [ -n "${INPUT_FAIL_ON:-}" ]; then
    args+=("--fail-on=$INPUT_FAIL_ON")
fi
if [ "${INPUT_FAIL_ON_SKIPPED:-false}" = true ]; then
    args+=(--fail-on-skipped)
fi
# A baseline is for the gate: with the gate off there is nothing for it to
# do, and Shorline takes it without --fail-on for a mistake.
if [ -n "${INPUT_BASELINE:-}" ] && [ -n "${INPUT_FAIL_ON:-}" ]; then
    args+=("--baseline=$INPUT_BASELINE")
fi
# One pattern per line. The `=` form keeps a pattern that starts with `-`
# a value.
while IFS= read -r pattern || [ -n "$pattern" ]; do
    pattern=${pattern%$'\r'}
    if [[ $pattern =~ ^[[:space:]]*$ ]]; then
        continue
    fi
    args+=("--exclude=$pattern")
done <<<"${INPUT_EXCLUDE:-}"
# After `--`, a path that starts with `-` is still a path.
args+=(-- "${INPUT_PATH:-.}")

# Git Bash would turn an argument that looks like a POSIX path, such as
# the pattern `/src/test/`, into a Windows one. The paths above are
# Windows paths already.
set +e
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$SHORLINE" "${args[@]}"
code=$?
set -e

case $code in
0 | 1) ;;
*)
    echo "exit-code=$code" >>"$GITHUB_OUTPUT"
    fail "the scan stopped with exit code $code; the error is above"
    ;;
esac

{
    echo "cbom=$cbom"
    echo "sarif=$sarif"
} >>"$GITHUB_OUTPUT"
cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
# Last: if a line above fails, the output stays empty, so a test cannot
# take this step's failure for the gate's.
echo "exit-code=$code" >>"$GITHUB_OUTPUT"
