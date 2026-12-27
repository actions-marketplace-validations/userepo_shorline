#!/usr/bin/env python3
"""Lists the findings that need a look and that no alert or draw shows.

    marks.py list PROJECT --binary FILE --scans DIR
                  --earlier-binary FILE --earlier DIR --clones DIR
        Finds the mark, as a default or not, that two builds give each call
        outside test code that does not alert: those rated `fine` or not
        rated, TLS contexts among them, and keys built from bytes. Adds to
        marks.tsv each one that is new, that changed its mark, or whose
        mark cannot be told.
        --binary made the scans in --scans, --earlier-binary those of an
        earlier build in --earlier. A project is listed once for a build.
    marks.py count
        Checks that each call in marks.tsv has been read, and that the draw
        has each new one whose name is left to it. Prints how many there
        are and how many marks and names are wrong, in Markdown. A name
        that is not settled counts as wrong.

An alert's text says when it is a default, so score.py reads those. The
CBOM gives one mark to all calls of an algorithm. So each file with a call
that does not alert is scanned with every other Java file of the project
excluded: Shorline still reads their constants, but lists only this file's
calls. Where the file has several calls of one algorithm, each is looked at
in a copy of the project's Java files in which the others have another
name. The clones are only read.

The draw of score.py takes every new call that names an algorithm, and its
label covers the name. It takes no key and no TLS context that does not
alert, so the names of new ones are checked here.

Needs score.py beside it, and only the Python standard library. See
README.md for the method.
"""

import argparse
import collections
import hashlib
import itertools
import json
import pathlib
import re
import subprocess
import sys
import tempfile

import score
from score import Problem, plural

COLUMNS = (
    "project", "build", "earlier", "change", "path", "line", "symbol",
    "algorithm", "sarif_rule", "mark", "before", "should", "name", "note",
)
# What a row records: that the two builds were compared, a call the earlier
# scan lacks, one marked otherwise there, and one whose mark a scan cannot
# show, in either build.
CHANGES = ("compared", "new", "mark", "unclear")
DEFAULT, PLAIN, UNCLEAR = "default", "plain", "unclear"
# What a labeler writes in `should`, from the code: the mark it calls for,
# or that this cannot be settled.
UNCERTAIN = "uncertain"
SHOULD = (DEFAULT, PLAIN, UNCERTAIN)
# What a labeler writes in `name`: whether the code can pass that name to
# that API. One that cannot be settled counts as wrong, as in the draw.
# `list` fills in the last where that is not asked: the call is not new, or
# the draw takes it.
RIGHT, WRONG, ELSEWHERE = "right", "wrong", "-"
NAME = (RIGHT, WRONG, UNCERTAIN, ELSEWHERE)
MISNAMED = {
    WRONG: "is not a name this call can have",
    UNCERTAIN: "is a name that is not settled, which counts as wrong",
}
# The asset types of what the draw leaves out.
PROTOCOL, KEY = "protocol", "related-crypto-material"
# What can stand between two parts of a call: blanks and comments.
GAP = r"(?:\s|//[^\n]*\n|/\*(?:[^*]|\*(?!/))*\*/)*"


# --- One file's calls -------------------------------------------------------


def only(path):
    """The options that leave out every Java file but the one at `path`.
    They are patterns as in .gitignore, where the last match counts.
    Shorline takes no backslash in one, so a character with a meaning
    there stands in brackets."""
    escaped = re.sub(r"([*?\[\]{}])", r"[\1]", path)
    return ["--exclude", "*.java", "--exclude", f"!/{escaped}"]


def scan(binary, root, path):
    """The CBOM of the file at `path` below `root`, read with the constants
    of every other file."""
    command = [str(binary), "scan", str(root), *only(path), "--cbom", "-"]
    try:
        done = subprocess.run(command, capture_output=True)
    except OSError as error:
        raise Problem(f"{binary}: {error}") from None
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", errors="replace").strip()
        raise Problem(f"the scan of {path} exited with {done.returncode}: {message}")
    try:
        return json.loads(done.stdout)
    except ValueError as error:
        raise Problem(f"the scan of {path} gave no CBOM: {error}") from None


def place(call):
    return call["path"], call["line"], call["symbol"], call["algorithm"]


def sightings(cbom, call):
    """For each component that lists `call`: whether its mark is that of a
    default, and the lines and symbols of all else it lists, with whether
    each is a call."""
    components = collections.defaultdict(list)
    for path, line, component, occurrence, is_call in score.occurrences(cbom, keys=True):
        components[id(component)].append((component, (path, line, occurrence["symbol"], is_call)))
    found = []
    for listed in components.values():
        component = listed[0][0]
        places = [at for _, at in listed]
        own = (call["path"], call["line"], call["symbol"], True)
        if component["name"] == call["algorithm"] and own in places:
            places.remove(own)
            default = score.properties(component)["shorline:confidence"] == ["default"]
            found.append((default, places))
    return found


def mark(cbom, call):
    """The mark of `call` in the CBOM of its file, and what else shares it.
    A mark as a default holds for all that share it; any other says only
    that one of them is no default. A CBOM that does not give the call its
    name shows no mark."""
    found = sightings(cbom, call)
    if not found:
        return UNCLEAR, []
    if all(default for default, _ in found):
        return DEFAULT, []
    others = [at for _, places in found for at in places]
    if len(found) == 1 and not others:
        return PLAIN, []
    return UNCLEAR, others


def call_of(symbol):
    """A pattern for the text that calls `symbol`, as `Cipher.getInstance`
    or `new SHA256Digest`, with or without its package. Group 1 is the last
    name. The class is matched too: a file can have a method of its own
    with the API's name, and who calls that one can decide a mark."""
    owner, last = re.split(r"[.\s]", symbol)[-2:]
    # Bounded, or a long chain of names would be gone through from each one.
    package = rf"(?:[\w$]+{GAP}\.{GAP}){{0,20}}"
    before = rf"new\b{GAP}{package}" if owner == "new" else rf"{package}{re.escape(owner)}{GAP}\.{GAP}"
    return re.compile(rf"(?<![\w$.]){before}({re.escape(last)})(?={GAP}\()")


def renamed(source, others):
    """`source` with another name for the API that each of `others` calls,
    so that a scan does not see them; none where a call is not found. A
    letter for a letter: the lines stay as they are."""
    # Lines as Shorline counts them. `splitlines` would end one at a form
    # feed too, and at a byte that is part of many a Chinese character.
    starts = [0, *(at.end() for at in re.finditer("\n", source)), len(source) + 1]
    ends = set()
    for _, line, symbol, _ in others:
        if line >= len(starts):
            return None
        found = call_of(symbol).finditer(source, starts[line - 1])
        here = [at.end(1) for at in itertools.takewhile(lambda at, end=starts[line]: at.start() < end, found)]
        if not here:
            return None
        ends.update(here)
    letters = list(source)
    for end in ends:
        letters[end - 1] = "_"
    return "".join(letters)


class Copy:
    """A copy of a clone's Java files, made when it is first needed."""

    def __init__(self, clone, folder):
        self.clone, self.root, self.made = clone, folder, False

    def make(self):
        if self.made:
            return
        # What .gitignore leaves out of the project's scan stays out here.
        listing = score.git(self.clone, "ls-files", "-z", "--", "*.java", "*.gitignore")
        for path in filter(None, listing.split("\0")):
            source, target = self.clone / path, self.root / path
            # A link is not followed by a scan, and may lead nowhere.
            if source.is_file() and not source.is_symlink():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes())
        self.made = True

    def mark_alone(self, binary, call, others):
        """The mark of `call` with `others` hidden, or `unclear` where that
        cannot be done: a constant has no call to hide, and two calls on
        one line can be taken for each other."""
        if any(not is_call or (line, symbol) == (call["line"], call["symbol"])
               for _, line, symbol, is_call in others):
            return UNCLEAR
        self.make()
        file = self.root / call["path"]
        original = file.read_bytes()
        # Each byte is one character, so what is no UTF-8 comes back as it was.
        changed = renamed(original.decode("latin-1"), others)
        if changed is None:
            return UNCLEAR
        try:
            file.write_bytes(changed.encode("latin-1"))
            cbom = scan(binary, self.root, call["path"])
        finally:
            file.write_bytes(original)
        return mark(cbom, call)[0]


def marks(calls, binary, clone, folder):
    """The mark that `binary` gives each of `calls`, by its place."""
    copy = Copy(clone, folder)
    result = {}
    by_file = collections.defaultdict(dict)
    for call in calls:
        by_file[call["path"]][place(call)] = call
    for path, here in sorted(by_file.items()):
        cbom = scan(binary, clone, path)
        for at, call in here.items():
            result[at], others = mark(cbom, call)
            if others:
                result[at] = copy.mark_alone(binary, call, others)
    return result


# --- list -------------------------------------------------------------------


def unalerted(cbom, project):
    """The calls outside test code that name their algorithm, protocol or
    key and do not alert, by their place. A key never alerts, whatever its
    verdict. `drawn` tells whether the draw takes such a call."""
    calls = {}
    for path, line, component, occurrence, is_call in score.occurrences(cbom, keys=True):
        props = score.properties(component)
        verdict = props["shorline:verdict"]
        kind = component.get("cryptoProperties", {}).get("assetType")
        if (is_call and props["shorline:confidence"] in score.NAMED
                and (kind == KEY or verdict in (["fine"], ["unknown"]))
                and not score.in_tests(path, project)):
            call = {"path": path, "line": line, "symbol": occurrence["symbol"], "algorithm": component["name"],
                    "sarif_rule": "/".join(verdict), "drawn": kind not in (PROTOCOL, KEY)}
            calls[place(call)] = call
    return calls


def check_clone(clone, commit):
    """Refuses a clone at another commit, or with changes."""
    head = score.git(clone, "rev-parse", "HEAD").strip()
    if head != commit:
        raise Problem(f"{clone} is at {head}, not {commit}")
    if score.git(clone, "status", "--porcelain").strip():
        raise Problem(f"{clone} has changes")


def check_binary(binary, scans):
    """Refuses a binary that did not make the scans in the folder."""
    try:
        made_by = (scans / "binary.sha256").read_text(encoding="utf-8").strip()
        given = hashlib.sha256(binary.read_bytes()).hexdigest()
    except OSError as error:
        raise Problem(str(error)) from None
    if given != made_by:
        raise Problem(f"{binary} did not make the scans in {scans}")


def list_marks(args):
    projects = score.read_projects(args.projects)
    name = args.project
    if name not in projects:
        raise Problem(f"{name} is not in {args.projects}")
    project, clone = projects[name], args.clones / name
    check_clone(clone, project["commit"])
    # A name with no folder would be hashed here but run from the PATH, and
    # `pathlib` makes one of `./shorline`.
    binary, earlier_binary = args.binary.resolve(), args.earlier_binary.resolve()
    check_binary(binary, args.scans)
    check_binary(earlier_binary, args.earlier)
    build, _, cbom = score.scan_build(args.scans, name)
    earlier_build, _, earlier = score.scan_build(args.earlier, name)
    if score.release(earlier_build) >= score.release(build):
        raise Problem(f"{name}: --earlier holds a scan of {earlier_build}, which is not older than {build}")
    path = args.labels / "marks.tsv"
    if any(row["project"] == name and row["build"] == build for row in score.read_tsv(path, COLUMNS)):
        raise Problem(f"{name} is already listed for {build}")

    calls = unalerted(cbom, project)
    known = unalerted(earlier, project)
    in_both = [call for at, call in calls.items() if at in known]
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        now = marks(calls.values(), binary, clone, folder / "now")
        before = marks(in_both, earlier_binary, clone, folder / "before")

    compared = {"project": name, "build": build, "earlier": earlier_build}
    rows = [dict(compared, change="compared")]
    for at, call in calls.items():
        mark_now, mark_before = now[at], before.get(at, "")
        if not mark_before:
            change = "new"
        elif UNCLEAR in (mark_now, mark_before):
            change = "unclear"
        elif mark_now != mark_before:
            change = "mark"
        else:
            continue
        name_label = "" if change == "new" and not call["drawn"] else ELSEWHERE
        rows.append(dict(call, **compared, change=change, mark=mark_now, before=mark_before, name=name_label))
    score.append_all([(path, COLUMNS, rows)])
    untold = sum(row.get("mark") == UNCLEAR for row in rows)
    print(f"{name}: {plural(len(calls), 'call')}, {len(rows) - 1} to read, {untold} with an unclear mark")


# --- count ------------------------------------------------------------------


def comparison(row):
    return row["project"], row["build"], row["earlier"]


def check_rows(listed, draws, changes, path):
    """Refuses a row that the table would leave out or count twice, and a
    new call left to the draw that the draw does not have."""
    builds = collections.Counter((draw["project"], draw["build"]) for draw in draws)
    for (project, build), times in builds.items():
        if times > 1:
            raise Problem(f"{path}: {project} at {build} is compared twice")
    compared = {comparison(draw) for draw in draws}
    drawn = {(*comparison(row), *place(row)) for row in changes if row["change"] == "new"}
    seen = set()
    for row in listed:
        where = f"{path}: {row['project']} {row['path']}:{row['line']}"
        if comparison(row) not in compared:
            raise Problem(f"{where} has no `compared` row for {row['build']} and {row['earlier']}")
        call = (*comparison(row), *place(row))
        if call in seen:
            raise Problem(f"{where}: {row['algorithm']} is there twice")
        seen.add(call)
        if (row["change"], row["name"]) == ("new", ELSEWHERE) and call not in drawn:
            raise Problem(f"{where} has name '-', but changes.tsv does not list the call as new")


def count(args):
    path = args.labels / "marks.tsv"
    rows = score.read_tsv(path, COLUMNS)
    if not rows:
        raise Problem(f"{path} has no rows")
    score.check_values(rows, "change", CHANGES, path)
    listed = [row for row in rows if row["change"] != "compared"]
    score.check_values(listed, "mark", (DEFAULT, PLAIN, UNCLEAR), path)
    score.check_values(listed, "should", SHOULD, path, required=False)
    score.check_values(listed, "name", NAME, path, required=False)
    unread = [row for row in listed if not (row["should"] and row["name"])]
    if unread:
        first = unread[0]
        raise Problem(f"{path}: {plural(len(unread), 'call')} not read yet, "
                      f"first {first['project']} {first['path']}:{first['line']}")
    draws = [row for row in rows if row["change"] == "compared"]
    changes = score.read_tsv(args.labels / "changes.tsv", score.CHANGES_COLUMNS)
    check_rows(listed, draws, changes, path)
    print("| Project | Build | Earlier build | Calls read | New | Mark changed "
          "| Marks not told | Marks not settled | Marks off | Names wrong |")
    print("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    faults = []
    for draw in draws:
        own = [row for row in listed if comparison(row) == comparison(draw)]
        # Where Shorline's mark or the right one is not known, none is off.
        off = [row for row in own if row["mark"] != UNCLEAR and row["should"] not in (UNCERTAIN, row["mark"])]
        misnamed = [row for row in own if row["name"] in MISNAMED]
        faults += [(row, f"is marked {row['mark']}, and should be {row['should']}") for row in off]
        faults += [(row, MISNAMED[row["name"]]) for row in misnamed]
        kinds = collections.Counter(row["change"] for row in own)
        untold = sum(row["mark"] == UNCLEAR for row in own)
        unsettled = sum(row["should"] == UNCERTAIN for row in own)
        print(f"| {draw['project']} | {draw['build']} | {draw['earlier']} | {len(own)} | {kinds['new']} "
              f"| {kinds['mark']} | {untold} | {unsettled} | {len(off)} | {len(misnamed)} |")
    if faults:
        print()
    for row, fault in faults:
        print(f"- {row['project']} at {row['build']}, `{row['path']}` line {row['line']}: {row['algorithm']} {fault}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--projects", type=pathlib.Path, default=score.HERE / "projects.tsv")
    parser.add_argument("--labels", type=pathlib.Path, default=score.HERE / "labels")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="add a project's calls that need a look to marks.tsv")
    listing.add_argument("project")
    listing.add_argument("--binary", type=pathlib.Path, required=True, help="the build that made --scans")
    listing.add_argument("--scans", type=pathlib.Path, required=True)
    listing.add_argument("--earlier-binary", type=pathlib.Path, required=True, help="the build that made --earlier")
    listing.add_argument("--earlier", type=pathlib.Path, required=True, help="a folder of an earlier build's scans")
    listing.add_argument("--clones", type=pathlib.Path, required=True)
    commands.add_parser("count", help="check that each call was read, and count the marks and names that are wrong")
    args = parser.parse_args(argv)
    try:
        {"list": list_marks, "count": count}[args.command](args)
    except Problem as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
