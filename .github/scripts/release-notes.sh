#!/usr/bin/env bash
# The release notes, with the section of CHANGELOG.md for the version.
#
# usage: release-notes.sh check <version> <changelog> [error|warning]
#        release-notes.sh notes <version> <changelog> <sums> <repository>
#
# `check` passes when the changelog has a section for the version. With
# none, a stable version gives an error, or a warning when the third
# argument says so, and a release candidate always gives a warning.
# `notes` writes the notes to standard output: what changed, when the
# changelog says, then the archives, the attestation command and the
# checksums in <sums>.
#
# A section starts at a heading "## <version>" and ends at the next "## "
# heading. Headings inside fenced code blocks don't count: a block opens
# with three or more backticks or tildes and closes with a line of at least
# as many of the same. A comment, <!-- to -->, that opens at the start of a
# line is left out, with any heading in it; text after it on its last line
# fails in the section read, where the notes would lose it. A block or
# comment left open fails. Nothing else of Markdown or HTML is read: a
# "## " line inside <pre> ends the section, so examples go in fenced blocks.
# A release candidate, such as 0.2.0-rc.1, takes the section of the version
# it leads to, 0.2.0, unless it has one of its own.
set -euo pipefail

# The usage lines of the comment above, wherever an edit moves them.
usage() {
    sed -n '/^# usage:/,/^#$/{/^#$/d;s/^# //p;}' "$0" >&2
    exit 2
}

# The lines of one version's section, without blank lines at either end.
section() {
    # awk reads to the end, so tr never writes to a closed pipe.
    tr -d '\r' <"$2" | awk -v version="$1" -v file="$2" '
        done { next }
        # A comment that opens at the start of a line, outside a code block,
        # runs to the line that closes it. The page shows none of it, so it
        # is no part of a section. It does show text after the comment on
        # that line, which is not copied, so such a line in the section
        # read fails. In any other section it takes nothing from the notes.
        comment {
            at = index($0, "-->")
            if (at) {
                comment = 0
                if (found && !after && substr($0, at + 3) !~ /^[ \t]*$/) after = NR
            }
            next
        }
        {
            line = $0
            sub(/^[ \t]*/, "", line)
            sub(/[ \t]*$/, "", line)
        }
        fence == "" && substr(line, 1, 4) == "<!--" {
            # From the third character on: <!--> is a whole comment.
            at = index(substr(line, 3), "-->")
            if (!at) { comment = 1; opened = NR }
            else if (found && !after && substr(line, at + 5) != "") after = NR
            next
        }
        # A block opens with a run of three or more backticks or tildes and
        # closes with a line of that character alone, at least as long, so
        # a block may show a shorter one or one of the other kind. A
        # backtick after an opening run of backticks makes it inline code.
        {
            c = substr(line, 1, 1)
            run = 0
            if (c == "`" || c == "~") {
                run = 1
                while (substr(line, run + 1, 1) == c) run++
            }
            if (fence == "") {
                if (run >= 3 && !(c == "`" && index(substr(line, run + 1), "`"))) {
                    fence = c; width = run; opened = NR
                }
            } else if (c == fence && run >= width && run == length(line)) {
                fence = ""
            }
        }
        fence == "" && /^## / {
            if (found) { done = 1; next }
            # Compared as text, never as numbers or a pattern: 0.1.1 is not
            # 0.1.10, and a dot is a dot.
            if (NF == 2 && $1 == "##" && $2 "" == version "") { found = 1; next }
        }
        !found { next }
        /^[ \t]*$/ { if (started) blank[++blanks] = $0; next }
        {
            for (i = 1; i <= blanks; i++) print blank[i]
            blanks = 0
            started = 1
            print
        }
        END {
            if (after) {
                printf "::error::%s: line %d has text after a comment, which is not copied: put the text on a line of its own\n", file, after > "/dev/stderr"
                exit 3
            }
            # Left open, a block or a comment hides every heading after it:
            # a section would run on into the older ones, or stop short,
            # or a version would not be found.
            if (!done && (comment || fence != "")) {
                printf "::error::%s: the %s opened at line %d is not closed\n", file, comment ? "comment" : "code block", opened > "/dev/stderr"
                exit 3
            }
        }
    '
}

# The section for the version, or for the version a release candidate
# leads to; empty when there is neither.
# The callers run it in a command substitution, where bash drops `set -e`,
# so a failure of `section` is passed on by hand.
changes() {
    local text
    text=$(section "$1" "$2") || return
    if [ -z "$text" ] && [ "$1" != "${1%%-*}" ]; then
        text=$(section "${1%%-*}" "$2") || return
    fi
    printf '%s' "$text"
}

check() {
    local version=$1 changelog=$2 level=$3
    local text
    text=$(changes "$version" "$changelog")
    if [ -n "$text" ]; then
        return
    fi
    case $version in
        *-*)
            echo "::warning::$changelog has no section for $version or ${version%%-*}, so its release notes will not say what changed"
            ;;
        *)
            echo "::$level::$changelog has no section for $version, or it is empty: the release notes copy it, so add it as the comment at the top of the file says"
            [ "$level" = warning ]
            ;;
    esac
}

notes() {
    local version=$1 changelog=$2 sums=$3 repository=$4
    local text
    text=$(changes "$version" "$changelog")
    archive() { echo "\`shorline-$version-$1\`"; }
    # One line per paragraph: a release page breaks lines where the text does.
    echo "Shorline $version finds quantum-vulnerable cryptography in Java code, lists the crypto libraries that Maven and Gradle builds declare, and writes a CycloneDX CBOM and a SARIF file."
    echo
    if [ -n "$text" ]; then
        echo "## What changed"
        echo
        printf '%s\n' "$text"
        echo
        echo "## Downloads"
        echo
    fi
    echo "| System | Archive |"
    echo "|---|---|"
    echo "| Linux, x86-64 | $(archive x86_64-unknown-linux-musl.tar.gz) |"
    echo "| Linux, ARM64 | $(archive aarch64-unknown-linux-musl.tar.gz) |"
    echo "| macOS, Apple silicon | $(archive aarch64-apple-darwin.tar.gz) |"
    echo "| Windows, x86-64 | $(archive x86_64-pc-windows-msvc.zip) |"
    echo
    echo "The Linux programs are static and run on any distribution."
    echo
    echo "The programs themselves are not signed. macOS may refuse to start one downloaded with a browser: allow it under System Settings > Privacy & Security, or run \`xattr -d com.apple.quarantine shorline\` in its directory. Windows may warn before its first start."
    echo
    echo "Each archive has a build attestation, a signed record of the workflow and the tag it was built from. To check it with the GitHub CLI:"
    echo
    echo '```'
    echo "gh attestation verify <archive> --repo $repository --signer-workflow $repository/.github/workflows/release.yml --source-ref refs/tags/v$version"
    echo '```'
    echo
    echo "SHA-256 checksums, also in \`SHA256SUMS\`:"
    echo
    echo '```'
    cat "$sums"
    echo '```'
}

# An empty version would match no section and give a misleading error.
[ -n "${2-}" ] || usage

case ${1-} in
    check)
        [ $# -eq 3 ] || [ $# -eq 4 ] || usage
        level=${4-error}
        case $level in error | warning) ;; *) usage ;; esac
        [ -f "$3" ] || { echo "::error::no file $3"; exit 1; }
        check "$2" "$3" "$level"
        ;;
    notes)
        [ $# -eq 5 ] || usage
        [ -f "$3" ] || { echo "::error::no file $3" >&2; exit 1; }
        notes "$2" "$3" "$4" "$5"
        ;;
    *) usage ;;
esac
