#!/usr/bin/env python3
"""Draws the samples of the accuracy run and computes its tables.

    score.py likely CLONE [--tests PATTERNS]
        Counts the lines of code outside test code that match the text of
        a file likely to hold a crypto call, for choosing a project.
        PATTERNS are its test directories, as in projects.tsv.
    score.py draw PROJECT --scans DIR --clones DIR [--earlier DIR]
        Adds PROJECT's sample to the label files: the calls to check for
        precision, the files to read for recall, and the tenth of each that
        a second labeler checks. A project is drawn once for each build.
        --earlier gives the scans of an earlier build: each finding they
        lack, and each alert they mark otherwise as a default, is drawn
        too, outside test code. changes.tsv gets a row for each of those,
        and for each named finding of the earlier build that this scan
        lacks, of any kind and in test code too.
    score.py uncertain
        Adds every call labeled `uncertain` to the second labeler's file.
    score.py score [--scans DIR]...
        Checks the label files and prints the tables in Markdown, ending
        with the SHA-256 of every input. With --scans, given once for each
        build's folder, it also checks each call marked found against the
        scan of its build.

DIR for --scans and --earlier holds NAME.sarif and NAME.cdx.json for each
project, as run.sh writes them, all from one build; DIR for --clones holds
each project's clone in NAME/.
Only the Python standard library is used. See README.md for the method.
"""

import argparse
import collections
import fnmatch
import hashlib
import json
import math
import pathlib
import re
import subprocess
import sys
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent

# Fixed before any new project was scanned, so no sample can be redrawn
# until it pleases.
SEED = "shorline-accuracy-2026-12-11"

# Sample sizes for each project.
ALERTS_OUTSIDE_TESTS = 50
ALERTS_IN_TESTS = 15
FINE_OUTSIDE_TESTS = 15
LIKELY_FILES = 25
OTHER_FILES = 10
# The share of each sample the second labeler checks.
CHECKED_SHARE = 0.10
# Below this many calls a project's percentages are not given.
LEAST_FOR_PERCENT = 20
BOOTSTRAP_ROUNDS = 2000

# Code for tests, examples, samples and benchmarks in every project; each
# project lists its own in projects.tsv.
SHARED_TEST_PATTERNS = (
    "**/src/test*/",
    "**/src/it/",
    "**/src/integration-test/",
    "**/src/integrationTest/",
    "**/src/jmh/",
)

NAME_CONSTANT_RULE = "java/name-constant"

# How the text of an alert says that other code can set another name. The
# CBOM has no such mark for one call: it marks a component as a default
# only when every call in it is one.
DEFAULT_MARK = " It is a default: "

# The text that makes a file likely to hold a call that selects an
# algorithm; each part is one kind of call that README.md counts. The list
# comes from the JDK and BouncyCastle, not from Shorline's rules.
LIKELY = re.compile(
    r"\b(?:AlgorithmParameterGenerator|AlgorithmParameters|Cipher|KDF|KEM"
    r"|KeyAgreement|KeyFactory|KeyGenerator|KeyPairGenerator|Mac"
    r"|MessageDigest|SecretKeyFactory|Signature)\s*\.\s*getInstance\s*\("
    r"|\bnew\s+(?:[\w$]+\s*\.\s*)*(?:ECGenParameterSpec|NamedParameterSpec)\s*\("
    r"|\b\w*NamedCurve(?:s|Table)\s*\.\s*(?:getByName|getByOID|getParameterSpec)\s*\("
    r"|\borg\.bouncycastle\.(?:pqc\.)?crypto\."
    r"|\bJcaContentSignerBuilder\b"
)
# Any other file that may touch cryptography.
OTHER = re.compile(
    r"\b(?:java\.security|javax\.crypto|org\.bouncycastle)\."
    r"|\bgetInstance\s*\("
)

PRECISION_COLUMNS = (
    "id", "project", "build", "group", "path", "line", "rule", "symbol",
    "algorithm", "sarif_rule", "label", "reason", "details", "note",
)
SECOND_PRECISION_COLUMNS = (
    "id", "project", "build", "path", "line", "rule", "symbol", "algorithm",
    "sarif_rule", "label", "reason", "note",
)
FILES_COLUMNS = ("project", "group", "candidates", "path", "calls")
SECOND_FILES_COLUMNS = ("project", "path", "calls")
RECALL_COLUMNS = (
    "project", "build", "path", "line", "kind", "api", "algorithm",
    "covered", "found", "named", "cause", "note",
)
SECOND_RECALL_COLUMNS = ("project", "path", "line", "kind", "api", "algorithm")
CHANGES_COLUMNS = (
    "project", "build", "earlier", "change", "id", "path", "line", "symbol",
    "algorithm", "sarif_rule",
)

LABELS = ("correct", "wrong", "uncertain")
REASONS = ("class", "algorithm", "verdict", "repeat", "other")
DETAILS = ("right", "wrong", "none")
KINDS = ("call", "key-spec", "random", "keystore", "certificate", "tls", "config", "other")
CAUSES = (
    "other-file", "parameter", "config", "no-rule", "name-missing",
    "wrong-name", "wrapper", "not-read", "bug",
)
GROUPS = ("alert", "alert-test", "fine", "weak-now", "new")
# The projects that are new and were scanned while 0.1.0 was made. The
# unseen ones came later, and have rows of their own: those of 0.3.0, those
# of 0.4.0, and the one kept for a fix.
NEW_ROLES = ("first", "held-back", "reserve")
UNSEEN_ROLES = ("unseen", "unseen-0.4.0", "unseen-reserve")
ROLES = ("known", *NEW_ROLES, *UNSEEN_ROLES)
YES_NO = ("yes", "no")
# What a draw given an earlier build's scan records: that it compared the
# two, each finding outside test code that is new or is an alert marked
# otherwise as a default, and each named finding that the later scan lost.
CHANGES = ("compared", "new", "mark", "lost")


class Problem(Exception):
    """A label file or a scan that the script refuses to go on with."""


def plural(count, noun):
    """`3 calls`, or `1 call`."""
    return f"{count} {noun}" + ("" if count == 1 else "s")


# --- Projects and paths ---------------------------------------------------


def read_projects(path):
    """Returns {name: {role, url, commit, tests}} in the file's order."""
    if not path.is_file():
        raise Problem(f"{path} is not a file")
    projects = {}
    rows = read_tsv(path, ("name", "role", "url", "commit", "tests"), comments=True)
    for row in rows:
        if row["name"] in projects:
            raise Problem(f"{path}: {row['name']} is listed more than once")
        if row["role"] not in ROLES:
            raise Problem(f"{path}: {row['name']} has role {row['role']!r}")
        if not re.fullmatch(r"[0-9a-f]{40}", row["commit"]):
            raise Problem(f"{path}: {row['name']} has no full commit")
        tests = [] if row["tests"] == "-" else row["tests"].split()
        projects[row["name"]] = dict(row, tests=list(SHARED_TEST_PATTERNS) + tests)
    return projects


def matches(path, pattern):
    """Whether the file at `path` lies in the directory `pattern` names."""
    dirs = path.split("/")[:-1]
    parts = pattern.strip("/").split("/")

    def walk(p, d):
        if p == len(parts):
            return True
        if parts[p] == "**":
            return walk(p + 1, d) or (d < len(dirs) and walk(p, d + 1))
        return d < len(dirs) and fnmatch.fnmatchcase(dirs[d], parts[p]) and walk(p + 1, d + 1)

    return walk(0, 0)


def in_tests(path, project):
    return any(matches(path, pattern) for pattern in project["tests"])


# --- Drawing by hash --------------------------------------------------------


def digest(*parts):
    return hashlib.sha256("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()


def draw_order(purpose, keys):
    """`keys` sorted by the SHA-256 of the seed, the purpose and the key."""
    return sorted(keys, key=lambda key: (digest(SEED, purpose, key), key))


def blind_ids(rows):
    """The ids of the calls the second labeler checks blind: a tenth,
    rounded up, of the calls drawn for each project and build."""
    by_draw = collections.defaultdict(list)
    for row in rows:
        by_draw[(row["project"], row["build"])].append(row["id"])
    blind = set()
    for ids in by_draw.values():
        blind.update(draw_order("check", ids)[: math.ceil(CHECKED_SHARE * len(ids))])
    return blind


def unique_keys(items, key_of):
    """Gives equal keys a count, so no two items share one."""
    seen = collections.Counter()
    for item in items:
        key = key_of(item)
        seen[key] += 1
        item["key"] = key if seen[key] == 1 else f"{key}|{seen[key]}"
    return items


# --- Reading the scans ------------------------------------------------------


def load_json(path):
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError) as error:
        raise Problem(f"{path}: {error}") from None


def scan_build(scans, name):
    """The Shorline version both outputs of the project's scan name."""
    sarif = load_json(scans / f"{name}.sarif")
    cbom = load_json(scans / f"{name}.cdx.json")
    sarif_version = sarif["runs"][0]["tool"]["driver"].get("semanticVersion")
    tools = cbom.get("metadata", {}).get("tools", {}).get("components", [])
    cbom_versions = {tool.get("version") for tool in tools if tool.get("name") == "shorline"}
    if not sarif_version or cbom_versions != {sarif_version}:
        raise Problem(f"{name}: the SARIF file and the CBOM name different builds")
    return sarif_version, sarif, cbom


def release(build):
    """The place of a build among the releases. A release candidate comes
    before its release."""
    parts = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?", build)
    if not parts:
        raise Problem(f"{build} is no version of a release or a release candidate")
    *version, candidate = parts.groups()
    return (*map(int, version), math.inf if candidate is None else int(candidate))


def in_release_order(builds):
    """The builds as they were released. One that is no version of a release
    goes last, by its text."""

    def place(build):
        try:
            return 0, release(build), build
        except Problem:
            return 1, (), build

    return sorted(builds, key=place)


def properties(component):
    values = collections.defaultdict(list)
    for prop in component.get("properties", []):
        values[prop["name"]].append(prop["value"])
    return values


def is_call(occurrence):
    """Whether the snippet calls what the symbol names: the symbol's last
    name followed by `(`, as `getInstance(` for `X.getInstance`, or
    `SHA256Digest(` for `new SHA256Digest`, which the code may write with
    its package. A constant's snippet is its declaration."""
    symbol = occurrence.get("symbol", "")
    snippet = occurrence.get("additionalContext", "")
    if not symbol or not snippet:
        raise Problem(f"{occurrence.get('location')}:{occurrence.get('line')} has no symbol or snippet")
    last = re.split(r"[.\s]", symbol)[-1]
    return re.search(r"\b" + re.escape(last) + r"\s*\(", snippet) is not None


def occurrences(cbom, keys=False):
    """Each place in the CBOM where an algorithm is called or named, or a
    protocol is selected: (path, line, component, occurrence, is_call).

    A key built from bytes is a component of its own, which is no call:
    key specs are counted apart, in recall.tsv. With `keys` they are
    given too."""
    kinds = (None, "algorithm", "protocol") + (("related-crypto-material",) if keys else ())
    places = []
    for component in cbom.get("components", []):
        if component.get("type") != "cryptographic-asset":
            continue
        asset_type = component.get("cryptoProperties", {}).get("assetType")
        if asset_type not in kinds:
            continue
        rules = set(properties(component)["shorline:rule"])
        for occurrence in component.get("evidence", {}).get("occurrences", []):
            call = is_call(occurrence)
            where = f"{occurrence['location']}:{occurrence['line']}"
            if rules == {NAME_CONSTANT_RULE} and call:
                raise Problem(f"{where}: a name constant reads as a call")
            if NAME_CONSTANT_RULE not in rules and not call:
                raise Problem(f"{where}: a call reads as a name constant")
            places.append((occurrence["location"], occurrence["line"], component, occurrence, call))
    return places


def alerts(sarif, cbom):
    """The calls that alert: SARIF's results, with the symbol the CBOM gives
    the call at the same place when only one call is there."""
    symbols = collections.defaultdict(set)
    for path, line, _, occurrence, call in occurrences(cbom):
        if call:
            symbols[(path, line)].add(occurrence["symbol"])
    calls = []
    for result in sarif["runs"][0].get("results", []):
        place = result["locations"][0]["physicalLocation"]
        path = urllib.parse.unquote(place["artifactLocation"]["uri"])
        line = place["region"]["startLine"]
        props = result.get("properties", {})
        at = symbols.get((path, line), set())
        calls.append({
            "path": path,
            "line": line,
            "rule": props.get("shorline:rule", ""),
            "symbol": next(iter(at)) if len(at) == 1 else "",
            "algorithm": props.get("shorline:algorithm", ""),
            "sarif_rule": result["ruleId"],
            "default": DEFAULT_MARK in result["message"]["text"],
        })
    return calls


# A default names the algorithm too: the one the code passes unless it is
# given another, which is a call to check like any other.
NAMED = (["high"], ["default"])


def rated_calls(cbom, verdict):
    """The calls with this verdict that name their algorithm, plainly or as
    a default. A protocol is no algorithm."""
    calls = []
    for path, line, component, occurrence, call in occurrences(cbom):
        props = properties(component)
        if not call or props["shorline:confidence"] not in NAMED or props["shorline:verdict"] != [verdict]:
            continue
        if component.get("cryptoProperties", {}).get("assetType") == "protocol":
            continue
        rules = [rule for rule in props["shorline:rule"] if rule != NAME_CONSTANT_RULE]
        calls.append({
            "path": path,
            "line": line,
            "rule": rules[0] if len(rules) == 1 else "",
            "symbol": occurrence["symbol"],
            "algorithm": component["name"],
            "sarif_rule": verdict,
        })
    return calls


def added(calls, cbom, earlier):
    """Those of `calls`, which the CBOM lists, that the earlier CBOM does
    not. A finding is the same when its path, line, symbol and algorithm
    are; where the CBOM lists one more often, the last ones are new."""

    def listed(document):
        return collections.Counter(
            (path, line, component["name"], occurrence["symbol"])
            for path, line, component, occurrence, call in occurrences(document) if call
        )

    here = listed(cbom)
    more = here - listed(earlier)
    known = {tuple(place) for *place, _ in here}
    symbols = collections.defaultdict(list)
    for *place, symbol in more:
        symbols[tuple(place)].append(symbol)
    new = []
    for call in reversed(calls):
        place = (call["path"], call["line"], call["algorithm"])
        # An alert that the CBOM names otherwise would never read as new.
        if place not in known:
            raise Problem(f"{call['path']}:{call['line']}: the scan reports {call['algorithm']}, "
                          "but its CBOM lists no such call there")
        # An alert on a line with several calls has no symbol: any may be its own.
        for symbol in [call["symbol"]] if call["symbol"] else symbols[place]:
            if more[(*place, symbol)]:
                more[(*place, symbol)] -= 1
                new.append(call)
                break
    return new[::-1]


def lost_findings(cbom, earlier):
    """The named findings of the earlier CBOM that this one lacks. Each kind
    counts, and test code too: a call that selects an algorithm, a TLS
    context and a key built from bytes all take their name through the same
    reading, and a list needs no labels. A finding is the same when its
    path, line, symbol and name are; `sarif_rule` holds its verdict."""

    def named(document):
        return [
            {"path": path, "line": line, "symbol": occurrence["symbol"], "algorithm": component["name"],
             "sarif_rule": "/".join(properties(component)["shorline:verdict"])}
            for path, line, component, occurrence, call in occurrences(document, keys=True)
            if call and properties(component)["shorline:confidence"] in NAMED
        ]

    def place(finding):
        return finding["path"], finding["line"], finding["algorithm"], finding["symbol"]

    left = collections.Counter(place(finding) for finding in named(cbom))
    lost = []
    for finding in named(earlier):
        if left[place(finding)]:
            left[place(finding)] -= 1
        else:
            lost.append(finding)
    return lost


def remarked(calls, earlier):
    """Those of the alerts `calls` that the `earlier` alerts mark otherwise:
    as a default where these do not, or the other way. An alert is the same
    when its path, line, rule and algorithm are, which is how Shorline tells
    two alerts apart. The symbol would not do: it comes from the CBOM, and
    is empty where a line holds calls with several."""

    def marks(alerts_):
        return collections.Counter((place(call), call["default"]) for call in alerts_)

    def place(call):
        return call["path"], call["line"], call["sarif_rule"], call["algorithm"]

    now, before = marks(calls), marks(earlier)
    gained, lost = now - before, before - now
    # One more of the same alert has no other mark that went away.
    return [call for call in calls
            if gained[(place(call), call["default"])] and lost[(place(call), not call["default"])]]


# --- Label files ------------------------------------------------------------


def read_tsv(path, columns, comments=False):
    """The rows of a tab-separated file whose first line names `columns`.
    With `comments`, lines that start with `#` are left out. A line may end
    with CRLF, as some editors write it."""
    if not path.exists():
        return []
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise Problem(f"{path} is not UTF-8: {error}") from None
    if not text:
        # A file that a failed command made and never wrote to.
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    header, rows = None, []
    for number, line in enumerate(lines, start=1):
        line = line.removesuffix("\r")
        if not line or (comments and line.startswith("#")):
            continue
        values = line.split("\t")
        if header is None:
            header = values
            if tuple(values) != tuple(columns):
                raise Problem(f"{path}: the columns are not {' '.join(columns)}")
            continue
        if len(values) != len(columns):
            hint = ""
            if len(values) < len(columns):
                hint = "; an editor that strips trailing whitespace drops the tabs of empty fields at a line's end"
            raise Problem(f"{path}: line {number} has {len(values)} fields, not {len(columns)}{hint}")
        rows.append(dict(zip(columns, values)))
    if header is None:
        raise Problem(f"{path}: the columns are not {' '.join(columns)}")
    return rows


def check_append(path, columns, rows):
    """Refuses an existing file that does not read as `columns`, or a value
    that would break its row."""
    read_tsv(path, columns)
    for row in rows:
        for column in columns:
            value = str(row.get(column, ""))
            if "\t" in value or "\n" in value or "\r" in value:
                raise Problem(f"{path}: a value holds a tab or a line break: {value!r}")


def append_all(batches):
    """Appends each (path, columns, rows) in `batches`, starting a file with
    its header. Every file and value is checked and every file opened
    first, so a problem stops it before anything is written: a file that
    is read-only, or that another program has locked, would otherwise
    leave the files before it with rows and itself with none."""
    for path, columns, rows in batches:
        check_append(path, columns, rows)
    opened = []
    try:
        for path, columns, rows in batches:
            # A file that holds nothing, or only a byte-order mark, gets a header.
            new = not path.exists() or path.read_bytes() in (b"", b"\xef\xbb\xbf")
            if not rows and not new:
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            ended = new or path.read_bytes().endswith(b"\n")
            opened.append((open(path, "a", encoding="utf-8", newline=""), new, ended, columns, rows))
        for file, new, ended, columns, rows in opened:
            if new:
                file.write("\t".join(columns) + "\n")
            elif not ended:
                # An editor may have dropped the break after the last line.
                file.write("\n")
            for row in rows:
                file.write("\t".join(str(row.get(column, "")) for column in columns) + "\n")
    except OSError as error:
        raise Problem(f"a label file cannot be written: {error}") from None
    finally:
        for file, *_ in opened:
            file.close()


def label_paths(labels):
    return {
        "precision": labels / "precision.tsv",
        "files": labels / "files.tsv",
        "recall": labels / "recall.tsv",
        "second-precision": labels / "second-precision.tsv",
        "second-files": labels / "second-files.tsv",
        "second-recall": labels / "second-recall.tsv",
        "changes": labels / "changes.tsv",
    }


# --- draw -------------------------------------------------------------------


def git(clone, *args):
    """Standard output of a git command in the clone; a failure stops."""
    try:
        done = subprocess.run(["git", "-C", str(clone), *args], capture_output=True)
    except OSError as error:
        raise Problem(f"git: {error}") from None
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", errors="replace").strip()
        raise Problem(f"{clone} is not a clone git can read: {message}")
    return done.stdout.decode("utf-8")


def java_files(clone):
    listing = git(clone, "ls-files", "-z", "--", "*.java")
    return sorted(path for path in listing.split("\0") if path)


def candidates(clone, project):
    """The files outside test code that the two text searches match. Files
    in hidden directories are left out: Shorline skips them by design."""
    groups = {"likely": [], "other": []}
    for path in java_files(clone):
        if in_tests(path, project) or any(part.startswith(".") for part in path.split("/")):
            continue
        text = (clone / path).read_text(encoding="utf-8", errors="replace")
        if LIKELY.search(text):
            groups["likely"].append(path)
        elif OTHER.search(text):
            groups["other"].append(path)
    return groups


def likely_lines(clone, project):
    """How many lines of code outside test code match LIKELY. An import and
    a comment call nothing, and files in hidden directories are left out."""
    count = 0
    for path in java_files(clone):
        if in_tests(path, project) or any(part.startswith(".") for part in path.split("/")):
            continue
        for line in (clone / path).read_text(encoding="utf-8", errors="replace").splitlines():
            if LIKELY.search(line) and not line.lstrip().startswith(("import ", "//", "/*", "*")):
                count += 1
    return count


def likely(args):
    project = {"tests": [*SHARED_TEST_PATTERNS, *args.tests.split()]}
    print(likely_lines(args.clone, project))


def draw(args):
    projects = read_projects(args.projects)
    if args.project not in projects:
        raise Problem(f"{args.project} is not in {args.projects}")
    project = projects[args.project]
    name = args.project
    clone = args.clones / name
    head = git(clone, "rev-parse", "HEAD").strip()
    if head != project["commit"]:
        raise Problem(f"{clone} is at {head}, not {project['commit']}")
    # The files to read are picked from the working tree.
    if git(clone, "status", "--porcelain").strip():
        raise Problem(f"{clone} has changes")
    build, sarif, cbom = scan_build(args.scans, name)
    paths = label_paths(args.labels)
    # A draw that takes no call leaves a row in changes.tsv alone.
    drawn = read_tsv(paths["precision"], PRECISION_COLUMNS) + read_tsv(paths["changes"], CHANGES_COLUMNS)
    if any(row["project"] == name and row["build"] == build for row in drawn):
        raise Problem(f"{name} is already drawn for {build}")
    earlier_build, earlier_sarif, earlier = None, None, None
    if args.earlier:
        earlier_build, earlier_sarif, earlier = scan_build(args.earlier, name)
        if release(earlier_build) >= release(build):
            raise Problem(f"{name}: --earlier holds a scan of {earlier_build}, which is not older than {build}")
    elif project["role"] in UNSEEN_ROLES or any(row["project"] == name for row in drawn):
        # Rows are only ever added, so a group left out by mistake stays out.
        raise Problem(f"{name} has an earlier scan to compare with: give its folder with --earlier")

    # The key leaves out the build, so a later build draws the same calls
    # where it reports them the same way; the id tells the builds apart.
    def key_of(call):
        return f"{name}|{call['path']}|{call['line']}|{call['sarif_rule']}|{call['algorithm']}"

    found = unique_keys(alerts(sarif, cbom), key_of)
    fine = unique_keys(rated_calls(cbom, "fine"), key_of)
    unrated = unique_keys(rated_calls(cbom, "unknown"), key_of)
    outside = [call for call in found if not in_tests(call["path"], project)]
    inside = [call for call in found if in_tests(call["path"], project)]
    fine = [call for call in fine if not in_tests(call["path"], project)]
    unrated = [call for call in unrated if not in_tests(call["path"], project)]

    def take(calls, count, group):
        by_key = {call["key"]: call for call in calls}
        return [dict(by_key[key], group=group) for key in draw_order("precision", by_key)[:count]]

    rows = take(outside, ALERTS_OUTSIDE_TESTS, "alert")
    picked = {row["key"] for row in rows}
    rows += [
        dict(call, group="weak-now")
        for call in outside
        if call["sarif_rule"].startswith("weak-now/") and call["key"] not in picked
    ]
    rows += take(inside, ALERTS_IN_TESTS, "alert-test")
    rows += take(fine, FINE_OUTSIDE_TESTS, "fine")
    new, marked, lost = [], [], []
    if earlier is not None:
        new = added(outside + fine + unrated, cbom, earlier)
        marked = [call for call in remarked(outside, alerts(earlier_sarif, earlier)) if call not in new]
        lost = lost_findings(cbom, earlier)
    picked = {row["key"] for row in rows}
    rows += [dict(call, group="new") for call in new + marked if call["key"] not in picked]
    for row in rows:
        row.update(id=digest(build, row["key"])[:12], project=name, build=build)
    # A new finding that another group took has no other mark of being new.
    changes = []
    if earlier is not None:
        ids = {row["key"]: row["id"] for row in rows}
        compared = {"project": name, "build": build, "earlier": earlier_build}
        changes.append(dict(compared, change="compared"))
        changes += [dict(call, **compared, change="new", id=ids[call["key"]]) for call in new]
        changes += [dict(call, **compared, change="mark", id=ids[call["key"]]) for call in marked]
        changes += [dict(call, **compared, change="lost", id="") for call in lost]

    checked = blind_ids(rows)
    if len({row["id"] for row in rows}) != len(rows):
        raise Problem(f"{name}: two calls drawn share an id")

    groups = candidates(clone, project)
    files = []
    for group, count in (("likely", LIKELY_FILES), ("other", OTHER_FILES)):
        for path in draw_order(f"files|{name}|{group}", groups[group])[:count]:
            files.append({"project": name, "group": group, "candidates": len(groups[group]), "path": path})
    known_files = read_tsv(paths["files"], FILES_COLUMNS)
    new_files = not any(row["project"] == name for row in known_files)
    checked_files = draw_order(f"check|{name}", [row["path"] for row in files])[: math.ceil(CHECKED_SHARE * len(files))]

    batches = [
        (paths["precision"], PRECISION_COLUMNS, rows),
        (paths["second-precision"], SECOND_PRECISION_COLUMNS, [row for row in rows if row["id"] in checked]),
    ]
    if new_files:
        # The files depend on the commit alone, so a later build reads the same ones.
        batches += [
            (paths["files"], FILES_COLUMNS, files),
            (paths["second-files"], SECOND_FILES_COLUMNS, [{"project": name, "path": path} for path in sorted(checked_files)]),
        ]
    if earlier is not None:
        batches.append((paths["changes"], CHANGES_COLUMNS, changes))
    append_all(batches)
    counts = collections.Counter(row["group"] for row in rows)
    print(f"{name} at {build}: " + ", ".join(f"{counts[group]} {group}" for group in GROUPS), file=sys.stderr)
    if earlier is not None:
        print(f"{name}: {plural(len(new) + len(marked), 'finding')} outside test code that the scan of "
              f"{earlier_build} lacks or marks otherwise, all drawn", file=sys.stderr)
        print(f"{name}: {plural(len(lost), 'named finding')} of {earlier_build} that this scan lacks, "
              "test code included", file=sys.stderr)
        for call in lost:
            print(f"  lost: {call['path']}:{call['line']} {call['algorithm']}", file=sys.stderr)
    if new_files:
        print(f"{name}: candidate files {len(groups['likely'])} likely, {len(groups['other'])} other; "
              f"{len(files)} drawn", file=sys.stderr)


# --- uncertain --------------------------------------------------------------


def uncertain(args):
    paths = label_paths(args.labels)
    mine = read_tsv(paths["precision"], PRECISION_COLUMNS)
    theirs = {row["id"] for row in read_tsv(paths["second-precision"], SECOND_PRECISION_COLUMNS)}
    rows = [row for row in mine if row["label"] == "uncertain" and row["id"] not in theirs]
    append_all([(paths["second-precision"], SECOND_PRECISION_COLUMNS, [dict(row, label="", reason="", note="") for row in rows])])
    print(f"{plural(len(rows), 'uncertain call')} added for the second labeler", file=sys.stderr)


# --- score ------------------------------------------------------------------


Z95 = 1.959963984540054


def wilson(correct, total):
    """The 95% Wilson score interval of correct / total."""
    if total == 0:
        return None
    p = correct / total
    scale = 1 + Z95 * Z95 / total
    center = (p + Z95 * Z95 / (2 * total)) / scale
    half = Z95 * math.sqrt(p * (1 - p) / total + Z95 * Z95 / (4 * total * total)) / scale
    # At 0 or at all correct, the bound is exact; rounding would leave it off.
    low = 0.0 if correct == 0 else max(0.0, center - half)
    high = 1.0 if correct == total else min(1.0, center + half)
    return low, high


def percent(value):
    return f"{100 * value:.1f}%"


def interval(bounds):
    return "-" if bounds is None else f"{percent(bounds[0])} to {percent(bounds[1])}"


def check_values(rows, column, allowed, where, required=True):
    for row in rows:
        value = row[column]
        if (value or required) and value not in allowed:
            raise Problem(f"{where}: {row.get('id') or row['path']} has {column} {value!r}")


def final_labels(mine, theirs, warnings):
    """My label and reason, or the second labeler's where mine is
    `uncertain`. A call neither of us can settle counts as wrong, with the
    reason `unsettled`."""
    by_id = {row["id"]: row for row in theirs}
    for row in mine:
        label, reason = row["label"], row["reason"]
        if label == "uncertain":
            other = by_id.get(row["id"], {}).get("label", "")
            if other in ("correct", "wrong"):
                label = other
                reason = by_id[row["id"]]["reason"]
            else:
                if not other:
                    warnings.append(f"{row['project']} {row['path']}:{row['line']} is uncertain and not yet checked")
                label, reason = "wrong", "unsettled"
        row["final"], row["final_reason"] = label, reason
    return mine


def pools(projects):
    """The groups of projects the tables pool: each role, and all new ones
    but those that are unseen."""
    by_role = collections.defaultdict(list)
    for name, project in projects.items():
        by_role[project["role"]].append(name)
    result = [(f"{role} projects", by_role[role]) for role in ROLES if by_role[role]]
    new = [name for name, project in projects.items() if project["role"] in NEW_ROLES]
    result.append(("all new projects", new))
    return result


def project_table(projects, precision, files, out):
    """The role and commit of each project drawn."""
    drawn = {row["project"] for row in precision} | {row["project"] for row in files}
    if not drawn:
        return
    out.append("## Projects\n")
    out.append("| Project | Role | Commit |")
    out.append("| --- | --- | --- |")
    for name, project in projects.items():
        if name in drawn:
            out.append(f"| {name} | {project['role']} | `{project['commit']}` |")
    out.append("")


def precision_tables(rows, projects, out):
    titles = {
        "alert": "Precision of calls that alert, outside test code",
        "alert-test": "Precision of calls that alert, in test code",
        "fine": "Precision of calls rated fine, outside test code",
        "weak-now": "weak-now calls outside test code that the draw did not pick",
        "new": "New findings outside test code that no other group took",
    }
    builds = in_release_order({row["build"] for row in rows})
    for group in GROUPS:
        out.append(f"## {titles[group]}\n")
        if group == "new":
            out.append("New means that the scan of an earlier build lacks the finding, or marks the alert otherwise "
                       "as a default. Only a draw given that scan takes any: the table of findings that differ "
                       "counts those draws, and `changes.tsv` names them.\n")
        labeled = [row for row in rows if row["group"] == group and row["final"]]
        lines = []
        for build in builds:
            for title, names in pools(projects) + [(name, [name]) for name in projects]:
                chosen = [row for row in labeled if row["build"] == build and row["project"] in names]
                if not chosen:
                    continue
                total = len(chosen)
                right = sum(row["final"] == "correct" for row in chosen)
                pooled = len(names) > 1
                share = percent(right / total) if total >= LEAST_FOR_PERCENT else "-"
                bounds = interval(wilson(right, total)) if pooled and total >= LEAST_FOR_PERCENT else "-"
                lines.append(f"| {title} | {build} | {total} | {right} | {share} | {bounds} |")
        if lines:
            out.append("| Projects | Build | Checked | Correct | Precision | 95% interval |")
            out.append("| --- | --- | ---: | ---: | ---: | --- |")
            out.extend(lines)
        else:
            # A header with no rows would not say whether rows are missing.
            out.append("None drawn." if group == "new" else "None.")
        out.append("")
    out.append("## Details of the calls checked\n")
    out.append("| Build | Right | Wrong | Not reported |")
    out.append("| --- | ---: | ---: | ---: |")
    for build in builds:
        details = collections.Counter(row["details"] for row in rows if row["build"] == build and row["details"])
        out.append(f"| {build} | {details['right']} | {details['wrong']} | {details['none']} |")
    out.append("")
    reasons = collections.Counter((row["build"], row["final_reason"]) for row in rows if row["final"] == "wrong")
    if reasons:
        out.append("## Why calls were wrong\n")
        out.append("| Build | Reason | Calls |")
        out.append("| --- | --- | ---: |")
        for build in builds:
            for reason in REASONS + ("unsettled",):
                if reasons[(build, reason)]:
                    out.append(f"| {build} | {reason} | {reasons[(build, reason)]} |")
        out.append("")


def changes_table(changes, precision, out):
    """What the draws given an earlier build's scan found to differ. The new
    findings are counted in whichever group took them."""
    out.append("## Findings that differ from an earlier build\n")
    draws = collections.Counter((row["build"], row["earlier"]) for row in changes if row["change"] == "compared")
    if not draws:
        # No draw so far was given an earlier scan.
        out.append("None compared.\n")
        return
    out.append("New findings are those outside test code that the earlier scan lacks, with the alerts it marks "
               "otherwise as a default. Each one is drawn for a label, in the group that took it. Lost findings are "
               "the named ones of the earlier scan that the later one lacks, of any kind and in test code too; "
               "a call that the later scan names otherwise is one lost and one new.\n")
    out.append("| Build | Earlier build | Projects | New | Marked otherwise | Labeled | Wrong | Lost |")
    out.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    final = {row["id"]: row["final"] for row in precision}
    for build in in_release_order({build for build, _ in draws}):
        for earlier in in_release_order({before for later, before in draws if later == build}):
            rows = [row for row in changes if (row["build"], row["earlier"]) == (build, earlier)]
            counts = collections.Counter(row["change"] for row in rows)
            labels = [final[row["id"]] for row in rows if row["change"] in ("new", "mark")]
            out.append(f"| {build} | {earlier} | {draws[(build, earlier)]} | {counts['new']} | {counts['mark']} "
                       f"| {sum(1 for label in labels if label)} | {labels.count('wrong')} | {counts['lost']} |")
    out.append("")


def recall_strata(files, recall, build, names, covered_only, scanned=frozenset()):
    """For each project and group: [(weight, calls, found, named)] per file.
    A project counts for the build when recall.tsv has rows for it, or when
    it was scanned with the build (`scanned` holds (project, build)) and its
    files read hold no calls."""
    calls_in = collections.defaultdict(list)
    for row in recall:
        if row["build"] == build and row["kind"] == "call" and (row["covered"] == "yes" or not covered_only):
            calls_in[(row["project"], row["path"])].append(row)
    drawn = collections.Counter((row["project"], row["group"]) for row in files)
    # A project read for another build only has no rows for this one.
    labeled = {row["project"] for row in recall if row["build"] == build}
    holding = {row["project"] for row in files if row["calls"] not in ("", "0")}
    labeled |= {project for project, built in scanned if built == build and project not in holding}
    strata = collections.defaultdict(list)
    for row in files:
        if row["project"] not in names or row["project"] not in labeled:
            continue
        stratum = (row["project"], row["group"])
        weight = int(row["candidates"]) / drawn[stratum]
        listed = calls_in[(row["project"], row["path"])]
        found = sum(call["found"] == "yes" for call in listed)
        named = sum(call["named"] == "yes" for call in listed)
        strata[stratum].append((weight, len(listed), found, named))
    return strata


def weighted(strata, column):
    """Weighted calls with `column` (2 found, 3 named) over weighted calls."""
    calls = sum(entry[0] * entry[1] for entries in strata.values() for entry in entries)
    hits = sum(entry[0] * entry[column] for entries in strata.values() for entry in entries)
    return (hits / calls) if calls else None


def bootstrap(strata, column, label):
    """A 95% interval for a weighted share, from files drawn again with
    replacement inside each project and group, by hash."""
    shares = []
    keys = sorted(strata)
    for round_ in range(BOOTSTRAP_ROUNDS):
        calls = hits = 0.0
        for key in keys:
            entries = strata[key]
            for i in range(len(entries)):
                pick = int(digest(SEED, "boot", label, round_, *key, i)[:12], 16) % len(entries)
                weight, listed = entries[pick][0], entries[pick][1]
                calls += weight * listed
                hits += weight * entries[pick][column]
        if calls:
            shares.append(hits / calls)
    if not shares:
        return None
    shares.sort()
    return shares[int(0.025 * (len(shares) - 1))], shares[int(math.ceil(0.975 * (len(shares) - 1)))]


def recall_tables(files, recall, projects, scanned, out):
    builds = in_release_order({row["build"] for row in recall} | {built for _, built in scanned})
    out.append("## Recall outside test code\n")
    out.append("Shares are weighted: a file stands for the files of its group that were not read.\n")
    out.append("| Projects | Build | Files read | Calls listed | Found | Named | Found, covered APIs | Named, covered APIs |")
    out.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    intervals = []
    for build in builds:
        for title, names in pools(projects) + [(name, [name]) for name in projects]:
            every = recall_strata(files, recall, build, names, covered_only=False, scanned=scanned)
            covered = recall_strata(files, recall, build, names, covered_only=True, scanned=scanned)
            read = sum(len(entries) for entries in every.values())
            listed = sum(entry[1] for entries in every.values() for entry in entries)
            if not read:
                continue
            if listed < LEAST_FOR_PERCENT:
                cells = ["-"] * 4
            else:
                cells = [
                    "-" if share is None else percent(share)
                    for share in (weighted(every, 2), weighted(every, 3), weighted(covered, 2), weighted(covered, 3))
                ]
            out.append(f"| {title} | {build} | {read} | {listed} | " + " | ".join(cells) + " |")
            if len(names) > 1 and listed >= LEAST_FOR_PERCENT:
                intervals.append((title, build, bootstrap(every, 2, f"{title}|found"), bootstrap(every, 3, f"{title}|named")))
    out.append("")
    if intervals:
        out.append("| Projects | Build | Found, 95% interval | Named, 95% interval |")
        out.append("| --- | --- | --- | --- |")
        for title, build, found, named in intervals:
            out.append(f"| {title} | {build} | {interval(found)} | {interval(named)} |")
        out.append("")
    causes = collections.Counter(
        (row["build"], row["cause"]) for row in recall if row["kind"] == "call" and row["named"] == "no"
    )
    if causes:
        out.append("## Why calls were not named\n")
        out.append("| Build | Cause | Calls |")
        out.append("| --- | --- | ---: |")
        for build in builds:
            for cause in CAUSES:
                if causes[(build, cause)]:
                    out.append(f"| {build} | {cause} | {causes[(build, cause)]} |")
        out.append("")
    kinds = collections.Counter((row["build"], row["kind"]) for row in recall if row["kind"] != "call")
    if kinds:
        out.append("## Crypto outside today's scope, in the files read\n")
        out.append("| Build | Kind | Uses |")
        out.append("| --- | --- | ---: |")
        for build in builds:
            for kind in KINDS[1:]:
                if kinds[(build, kind)]:
                    out.append(f"| {build} | {kind} | {kinds[(build, kind)]} |")
        out.append("")


def agreement_tables(precision, second_precision, recall, second_files, second_recall, out, warnings):
    mine = {row["id"]: row for row in precision}
    # Only the blind tenth: a settled `uncertain` call whose first label was
    # later changed is no random sample, and the two labels would agree.
    blind = blind_ids(precision)
    pairs = collections.Counter()
    for row in second_precision:
        if row["id"] not in blind:
            continue
        label, build = mine[row["id"]]["label"], mine[row["id"]]["build"]
        if row["label"] in ("correct", "wrong") and label in ("correct", "wrong"):
            pairs[(label, build, row["label"] == label)] += 1
    out.append("## Agreement between the two labelers\n")
    out.append("| Labels | Build | Checked by both | Agreed | Agreed, share |")
    out.append("| --- | --- | ---: | ---: | ---: |")
    builds = in_release_order({row["build"] for row in precision})
    for label in ("correct", "wrong"):
        # A row for each build: a call scanned again can be in two of them.
        for build in builds:
            agreed, differ = pairs[(label, build, True)], pairs[(label, build, False)]
            if agreed + differ:
                share = percent(agreed / (agreed + differ))
                out.append(f"| Calls labeled {label} | {build} | {agreed + differ} | {agreed} | {share} |")
            if differ > 0.05 * (agreed + differ):
                warnings.append(
                    f"{build}: the labelers disagree on more than 5% of the calls labeled {label}: label them all again"
                )
    first_build = {}
    for row in recall:
        first_build.setdefault(row["project"], row["build"])
    checked = {(row["project"], row["path"]) for row in second_files if row["calls"] != ""}

    def numbered(rows):
        """Each call as (project, path, line, count), so that two calls on
        one line stay two."""
        seen = collections.Counter()
        calls = set()
        for row in rows:
            key = (row["project"], row["path"], row["line"])
            if row["kind"] == "call" and key[:2] in checked:
                seen[key] += 1
                calls.add((*key, seen[key]))
        return calls

    my_calls = numbered(row for row in recall if row["build"] == first_build.get(row["project"]))
    their_calls = numbered(second_recall)
    if checked:
        either = my_calls | their_calls
        both = my_calls & their_calls
        share = percent(len(both) / len(either)) if either else "-"
        out.append(f"| Calls listed in {plural(len(checked), 'file')} | each project's first | {len(either)} | {len(both)} | {share} |")
    out.append("")


def file_digest(path, text=False):
    """The file's SHA-256; a text file's with CRLF line ends read as LF, as
    git stores the files of this folder."""
    data = path.read_bytes()
    if text:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def cbom_digest(path):
    """The CBOM's SHA-256 without its serial number and timestamp, which
    change on every scan, over its JSON with sorted keys and no spaces."""
    cbom = load_json(path)
    cbom.pop("serialNumber", None)
    cbom.get("metadata", {}).pop("timestamp", None)
    text = json.dumps(cbom, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def receipt(args, projects, out, warnings):
    """The SHA-256 of every file the tables come from, so anyone holding
    the files can tell that these tables are theirs."""
    rows = [
        ("`score.py`", file_digest(pathlib.Path(__file__).resolve(), text=True)),
        ("`projects.tsv`", file_digest(args.projects, text=True)),
    ]
    for path in label_paths(args.labels).values():
        if path.exists():
            rows.append((f"`labels/{path.name}`", file_digest(path, text=True)))
    for folder in args.scans:
        title = folder.resolve().name
        binary = folder / "binary.sha256"
        if binary.exists():
            value = binary.read_text(encoding="utf-8").strip()
            if not re.fullmatch(r"[0-9a-f]{64}", value):
                raise Problem(f"{binary} holds no SHA-256")
            version = folder / "version.txt"
            name = version.read_text(encoding="utf-8").strip() if version.exists() else "shorline"
            rows.append((f"The binary of `{title}`, `{name}`", value))
        else:
            warnings.append(f"{folder} holds no binary.sha256, so the results do not name the binary of its scans")
        for name in projects:
            sarif = folder / f"{name}.sarif"
            cbom = folder / f"{name}.cdx.json"
            if sarif.exists():
                rows.append((f"`{title}/{name}.sarif`", file_digest(sarif)))
            if cbom.exists():
                rows.append((f"`{title}/{name}.cdx.json`, without its serial number and timestamp", cbom_digest(cbom)))
    out.append("## Inputs\n")
    out.append("The SHA-256 of every file these tables come from. The same files give the same tables.\n")
    out.append("| File | SHA-256 |")
    out.append("| --- | --- |")
    out.extend(f"| {title} | `{value}` |" for title, value in rows)
    out.append("")


def read_scans(folders, projects):
    """The scans in the folders given, each build's in a folder of its own,
    as {(project, build): CBOM}."""
    scans = {}
    titles = set()
    for folder in folders:
        if not folder.is_dir():
            raise Problem(f"{folder} is not a folder")
        title = folder.resolve().name
        if title in titles:
            raise Problem(f"two folders named {title} were given to --scans")
        titles.add(title)
        for name in projects:
            if not (folder / f"{name}.sarif").exists():
                continue
            build, _, cbom = scan_build(folder, name)
            if (name, build) in scans:
                raise Problem(f"{folder}: a scan of {name} at {build} was given already")
            scans[(name, build)] = cbom
    return scans


def found_problems(recall, scans, warnings):
    """Calls marked found where the scan of their build has nothing, and the
    other way. Only the scans that calls were listed for are read."""
    places = {}
    problems = []
    unchecked = collections.Counter()
    for row in recall:
        if row["kind"] != "call":
            continue
        key = (row["project"], row["build"])
        if key not in scans:
            unchecked[key] += 1
            continue
        if key not in places:
            places[key] = {(path, line) for path, line, *_ in occurrences(scans[key])}
        seen = (row["path"], int(row["line"])) in places[key]
        if seen != (row["found"] == "yes"):
            problems.append(f"{row['project']} {row['path']}:{row['line']} is marked found={row['found']}, "
                            f"but the scan of {row['build']} {'has' if seen else 'has nothing'} there")
    for (name, build), count in sorted(unchecked.items()):
        warnings.append(f"no scan of {name} at {build} was given, so the found marks of {plural(count, 'call')} went unchecked")
    return problems


def check_changes(changes, precision):
    """Refuses rows of changes.tsv that no draw writes: the table counts
    them, and a new finding is found in precision.tsv by its id."""
    check_values(changes, "change", CHANGES, "changes.tsv")
    drawn = {row["id"]: (row["project"], row["build"]) for row in precision}
    compared, seen = {}, set()
    for row in changes:
        draw = (row["project"], row["build"])
        where = f"changes.tsv: {row['project']} at {row['build']}"
        if row["change"] == "compared":
            if draw in compared:
                raise Problem(f"{where} is compared twice")
            compared[draw] = row["earlier"]
            continue
        if compared.get(draw) != row["earlier"]:
            raise Problem(f"{where} has a row with no row before it that says the two builds were compared")
        if row["change"] == "lost":
            continue
        if drawn.get(row["id"]) != draw:
            raise Problem(f"{where}: {row['id']} is not in precision.tsv for that project and build")
        if row["id"] in seen:
            raise Problem(f"{where}: {row['id']} is there twice")
        seen.add(row["id"])


def score(args):
    projects = read_projects(args.projects)
    paths = label_paths(args.labels)
    precision = read_tsv(paths["precision"], PRECISION_COLUMNS)
    second_precision = read_tsv(paths["second-precision"], SECOND_PRECISION_COLUMNS)
    files = read_tsv(paths["files"], FILES_COLUMNS)
    recall = read_tsv(paths["recall"], RECALL_COLUMNS)
    second_files = read_tsv(paths["second-files"], SECOND_FILES_COLUMNS)
    second_recall = read_tsv(paths["second-recall"], SECOND_RECALL_COLUMNS)
    changes = read_tsv(paths["changes"], CHANGES_COLUMNS)

    for where, rows in (("precision.tsv", precision), ("second-precision.tsv", second_precision),
                        ("files.tsv", files), ("recall.tsv", recall),
                        ("second-files.tsv", second_files), ("second-recall.tsv", second_recall),
                        ("changes.tsv", changes)):
        check_values(rows, "project", projects, where)
    check_changes(changes, precision)
    check_values(precision, "group", GROUPS, "precision.tsv")
    check_values(precision, "label", LABELS, "precision.tsv", required=False)
    check_values(precision, "details", DETAILS, "precision.tsv", required=False)
    check_values(second_precision, "label", LABELS, "second-precision.tsv", required=False)
    for where, rows in (("precision.tsv", precision), ("second-precision.tsv", second_precision)):
        for row in rows:
            if row["label"] == "wrong" and row["reason"] not in REASONS:
                raise Problem(f"{where}: {row['id']} is wrong with no reason from {', '.join(REASONS)}")
    # A row repeated by accident would count twice.
    for where, rows, columns in (
        ("precision.tsv", precision, ("id",)), ("second-precision.tsv", second_precision, ("id",)),
        ("files.tsv", files, ("project", "path")), ("second-files.tsv", second_files, ("project", "path")),
    ):
        seen = set()
        for row in rows:
            key = tuple(row[column] for column in columns)
            if key in seen:
                raise Problem(f"{where}: {' '.join(key)} is there twice")
            seen.add(key)
    # A row of the second labeler that matches nothing would be left out
    # with no word; a spreadsheet can rewrite an id that is all digits.
    for where, rows, columns, first, first_rows in (
        ("second-precision.tsv", second_precision, ("id",), "precision.tsv", precision),
        ("second-files.tsv", second_files, ("project", "path"), "files.tsv", files),
    ):
        known = {tuple(row[column] for column in columns) for row in first_rows}
        for row in rows:
            key = tuple(row[column] for column in columns)
            if key not in known:
                raise Problem(f"{where}: {' '.join(key)} is not in {first}")
    check_values(recall, "kind", KINDS, "recall.tsv")
    for row in recall:
        where = f"recall.tsv: {row['project']} {row['path']}:{row['line']}"
        if not row["line"].isdigit():
            raise Problem(f"{where} has no line")
        if row["kind"] != "call":
            continue
        for column in ("covered", "found", "named"):
            if row[column] not in YES_NO:
                raise Problem(f"{where} has {column} {row[column]!r}")
        if row["named"] == "yes" and row["found"] != "yes":
            raise Problem(f"{where} is named but not found")
        if row["named"] == "no" and row["cause"] not in CAUSES:
            raise Problem(f"{where} is not named and has no cause from {', '.join(CAUSES)}")

    for row in files:
        if not row["candidates"].isdigit() or not (row["calls"] == "" or row["calls"].isdigit()):
            raise Problem(f"files.tsv: {row['project']} {row['path']} has no count in candidates or calls")
    for row in second_files:
        if not (row["calls"] == "" or row["calls"].isdigit()):
            raise Problem(f"second-files.tsv: {row['project']} {row['path']} has no count in calls")
    check_values(second_recall, "kind", KINDS, "second-recall.tsv")
    second_calls = collections.Counter()
    second_drawn = {(row["project"], row["path"]) for row in second_files}
    for row in second_recall:
        where = f"second-recall.tsv: {row['project']} {row['path']}"
        if not row["line"].isdigit():
            raise Problem(f"{where}:{row['line']} has no line")
        if (row["project"], row["path"]) not in second_drawn:
            raise Problem(f"{where} is not in second-files.tsv")
        if row["kind"] == "call":
            second_calls[(row["project"], row["path"])] += 1

    warnings = []
    unlabeled = sum(1 for row in precision if not row["label"])
    if unlabeled:
        warnings.append(f"{plural(unlabeled, 'call')} drawn for precision and not labeled yet")
    bare = sum(1 for row in precision if row["label"] in ("correct", "wrong") and not row["details"])
    if bare:
        warnings.append(f"{plural(bare, 'call')} labeled with no details, so the details table leaves them out")
    unread = collections.Counter(row["project"] for row in files if row["calls"] == "")
    for name, count in unread.items():
        warnings.append(f"{name}: {plural(count, 'file')} drawn and not read yet")
    # The agreement leaves out what the second labeler has not done yet.
    second_unlabeled = sum(1 for row in second_precision if not row["label"])
    if second_unlabeled:
        warnings.append(f"{plural(second_unlabeled, 'call')} for the second labeler not labeled yet")
    second_unread = sum(
        1 for row in second_files if row["calls"] == "" and not second_calls[(row["project"], row["path"])]
    )
    if second_unread:
        warnings.append(f"{plural(second_unread, 'file')} for the second labeler not read yet")
    for row in second_files:
        listed = second_calls[(row["project"], row["path"])]
        if row["calls"] == "":
            if listed:
                warnings.append(f"{row['project']} {row['path']}: second-recall.tsv lists calls, but calls in "
                                "second-files.tsv is empty, so the file is left out of the agreement")
        elif listed != int(row["calls"]):
            raise Problem(f"{row['project']} {row['path']}: second-files.tsv gives {plural(int(row['calls']), 'call')}, "
                          f"but second-recall.tsv lists {listed} of kind call")
    for row in files:
        if row["calls"] == "":
            continue
        for build in in_release_order({r["build"] for r in recall if r["project"] == row["project"]}):
            listed = sum(
                1 for r in recall
                if r["project"] == row["project"] and r["path"] == row["path"] and r["build"] == build and r["kind"] == "call"
            )
            if listed != int(row["calls"]):
                raise Problem(f"{row['project']} {row['path']}: files.tsv gives {plural(int(row['calls']), 'call')}, "
                              f"but recall.tsv lists {listed} of kind call for {build}")
    drawn = {(row["project"], row["path"]) for row in files}
    for row in recall:
        if (row["project"], row["path"]) not in drawn:
            raise Problem(f"recall.tsv: {row['project']} {row['path']} was not drawn")
    scans = read_scans(args.scans, projects)
    problems = found_problems(recall, scans, warnings) if args.scans else []
    if problems:
        raise Problem("\n".join(problems))
    # A project scanned with a build is read for that build too. A build
    # that reports no call for the project shows only in the scans given.
    holding = {row["project"] for row in files if row["calls"] not in ("", "0")}
    listed_for = {(row["project"], row["build"]) for row in recall}
    for name, build in sorted({(row["project"], row["build"]) for row in precision} | set(scans)):
        if name in holding and (name, build) not in listed_for:
            warnings.append(f"{name} is scanned with {build} and its files hold calls, but recall.tsv has no rows "
                            "for that build, so its recall leaves the project out")

    final_labels(precision, second_precision, warnings)
    read_files = [row for row in files if row["calls"] != ""]
    out = ["# Accuracy of Shorline\n", f"Samples drawn with the seed `{SEED}`.\n"]
    project_table(projects, precision, files, out)
    precision_tables(precision, projects, out)
    changes_table(changes, precision, out)
    scanned = {(row["project"], row["build"]) for row in precision}
    recall_tables(read_files, recall, projects, scanned, out)
    agreement_tables(precision, second_precision, recall, second_files, second_recall, out, warnings)
    receipt(args, projects, out, warnings)
    print("\n".join(out).rstrip())
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--projects", type=pathlib.Path, default=HERE / "projects.tsv")
    parser.add_argument("--labels", type=pathlib.Path, default=HERE / "labels")
    commands = parser.add_subparsers(dest="command", required=True)
    drawing = commands.add_parser("draw", help="add a project's sample to the label files")
    drawing.add_argument("project")
    drawing.add_argument("--scans", type=pathlib.Path, required=True)
    drawing.add_argument("--clones", type=pathlib.Path, required=True)
    drawing.add_argument("--earlier", type=pathlib.Path,
                         help="a folder of an earlier build's scans; each finding they lack or mark otherwise is drawn")
    counting = commands.add_parser("likely", help="count the lines of code likely to hold a crypto call")
    counting.add_argument("clone", type=pathlib.Path)
    counting.add_argument("--tests", default="", help="the project's test directories, as in projects.tsv")
    commands.add_parser("uncertain", help="add uncertain calls to the second labeler's file")
    scoring = commands.add_parser("score", help="check the labels and print the tables")
    scoring.add_argument("--scans", type=pathlib.Path, action="append", default=[],
                         help="a folder of one build's scans; give one for each build")
    args = parser.parse_args(argv)
    try:
        {"likely": likely, "draw": draw, "uncertain": uncertain, "score": score}[args.command](args)
    except Problem as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
