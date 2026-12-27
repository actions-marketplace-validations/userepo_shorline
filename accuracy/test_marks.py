#!/usr/bin/env python3
"""Tests for marks.py, on a small made-up project and a stand-in for the
scanner. Run: python3 test_marks.py

With the path of a Shorline binary in SHORLINE, one more test runs it."""

import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import marks  # noqa: E402
import score  # noqa: E402

MAIN = "src/main/java/org/harborline/"
SHORLINE = os.environ.get("SHORLINE")
# In the stand-in scanner, `/*new*/` before a name makes it a default in the
# later build, `/*old*/` in the earlier one and `/*both*/` in both. The
# earlier build reads no constant of another file.
SOURCES = {
    MAIN + "Names.java": 'class Names {\n    static final String TIDE = "SHA-512", LOCK = "3DES", WIRE = "TLS 1.2";\n}\n',
    MAIN + "Plain.java": 'class Plain {\n    Object a = Digest.getInstance("SHA-256");\n}\n',
    MAIN + "Turned.java": 'class Turned {\n    Object a = Digest.getInstance(/*new*/"SHA-256");\n}\n',
    MAIN + "Kept.java": 'class Kept {\n    Object a = Digest.getInstance(/*both*/"SHA-256");\n}\n',
    MAIN + "Far.java": "class Far {\n    Object a = Digest.getInstance(/*new*/Names.TIDE);\n}\n",
    MAIN + "Shared.java": (
        "class Shared {\n"
        '    Object a = Digest.getInstance("SHA-256");\n'
        '    Object b = Digest.getInstance(/*new*/"SHA-256");\n'
        "    Object c = Digest\n"
        '        .getInstance(/*new*/"SHA-256");\n'
        "}\n"
    ),
    MAIN + "Held.java": (
        "class Held {\n"
        '    static final String OWN = "SHA-384";\n'
        "    Object a = Digest.getInstance(/*new*/OWN);\n"
        "}\n"
    ),
    # Two calls on one line share a place.
    MAIN + "Pair.java": (
        "class Pair {\n"
        '    Object[] a = {Digest.getInstance(/*new*/"SHA-224"), Digest.getInstance(/*new*/"SHA-224")};\n'
        '    Object[] b = {Digest.getInstance(/*old*/"SHA3-256"), Digest.getInstance(/*old*/"SHA3-256")};\n'
        "}\n"
    ),
    MAIN + "Both.java": (
        "class Both {\n"
        '    static final String OWN = "SHA-512";\n'
        "    Object a = Digest.getInstance(/*new*/Names.TIDE);\n"
        "}\n"
    ),
    MAIN + "Rare.java": 'class Rare {\n    Object a = Digest.getInstance(/*new*/"BLAKE2b");\n}\n',
    MAIN + "Wire.java": (
        "class Wire {\n"
        '    Object a = Tls.getInstance(/*new*/"TLS 1.3");\n'
        "    Object b = Tls.getInstance(Names.WIRE);\n"
        "}\n"
    ),
    MAIN + "Chest.java": (
        "class Chest {\n"
        '    Object a = Raw.getInstance(/*new*/"AES");\n'
        '    Object b = Raw.getInstance(Names.LOCK);\n'
        "}\n"
    ),
    MAIN + "Loud.java": 'class Loud {\n    Object a = Digest.getInstance(/*new*/"MD5");\n}\n',
    "src/test/java/org/harborline/PlainTest.java":
        'class PlainTest {\n    Object a = Digest.getInstance(/*new*/"SHA-256");\n}\n',
}
CONSTANT = re.compile(r'(?:static final String|,) (\w+) = "([^"]+)"')
CALL = re.compile(r'(Digest|Tls|Raw)\s*\.\s*getInstance\((?:/\*(\w+)\*/)?(?:"([^"]+)"|(?:(\w+)\.)?(\w+))\)')
VERDICTS = {"MD5": "weak-now", "BLAKE2b": "unknown", "TLS 1.3": "unknown", "TLS 1.2": "unknown", "3DES key": "weak-now"}
KINDS = {"Digest": "algorithm", "Tls": "protocol", "Raw": "related-crypto-material"}


def cbom(root, paths, build):
    """What the stand-in scanner lists for `paths` below `root`."""
    components = {}

    def add(name, rule, default, path, line, symbol, snippet, kind="algorithm"):
        at = components.setdefault((name, kind), {"rules": set(), "default": True, "places": []})
        at["rules"].add(rule)
        at["default"] &= default
        at["places"].append({"location": path, "line": line, "symbol": symbol, "additionalContext": snippet})

    for path in paths:
        text = (root / path).read_text(encoding="utf-8")
        own = pathlib.PurePosixPath(path).stem
        constants = {(own, found[1]): found[2] for found in CONSTANT.finditer(text)}
        for found in CONSTANT.finditer(text):
            line = text.count("\n", 0, found.start()) + 1
            add(found[2], "java/name-constant", False, path, line, f"{own}.{found[1]}", found[0])
        if build == "9.9.9":
            for other in (root / MAIN).glob("*.java"):
                constants |= {(other.stem, found[1]): found[2] for found in CONSTANT.finditer(other.read_text())}
        for found in CALL.finditer(text):
            line = text.count("\n", 0, found.start()) + 1
            name = found[3] or constants.get((found[4] or own, found[5]))
            if name:
                name += " key" if found[1] == "Raw" else ""
                default = found[2] == "both" or found[2] == ("new" if build == "9.9.9" else "old")
                add(name, "java/jca/message-digest", default, path, line, f"{found[1]}.getInstance", found[0],
                    KINDS[found[1]])
    return {
        "metadata": {"tools": {"components": [{"name": "shorline", "version": build}]}},
        "components": [{
            "type": "cryptographic-asset",
            "name": name,
            "cryptoProperties": {"assetType": kind},
            "properties": [
                {"name": "shorline:confidence", "value": "default" if at["default"] else "high"},
                {"name": "shorline:verdict", "value": VERDICTS.get(name, "fine")},
                *({"name": "shorline:rule", "value": rule} for rule in sorted(at["rules"])),
            ],
            "evidence": {"occurrences": at["places"]},
        } for (name, kind), at in components.items()],
    }


def stand_in(binary, root, path):
    return cbom(root, [path], binary.read_text(encoding="utf-8"))


def git(directory, *args):
    return subprocess.run(
        ["git", "-C", str(directory), "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


class ListTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.clone = self.root / "clones" / "harbor"
        for path, text in SOURCES.items():
            (self.clone / path).parent.mkdir(parents=True, exist_ok=True)
            (self.clone / path).write_text(text, encoding="utf-8", newline="\n")
        git(self.clone, "init", "-q")
        git(self.clone, "add", ".")
        git(self.clone, "commit", "-q", "-m", "fixture")
        self.projects = self.root / "projects.tsv"
        self.projects.write_text(
            "name\trole\turl\tcommit\ttests\n"
            f"harbor\tunseen\thttps://example.invalid/harbor\t{git(self.clone, 'rev-parse', 'HEAD')}\t-\n",
            encoding="utf-8", newline="\n",
        )
        self.labels = self.root / "labels"
        self.later = self.build("later", "9.9.9")
        self.earlier = self.build("earlier", "9.9.8")

    def build(self, name, version):
        """A binary, which here holds its version, and its scan."""
        binary, scans = self.root / f"{name}.exe", self.root / name
        binary.write_text(version, encoding="utf-8")
        scans.mkdir()
        sarif = {"runs": [{"tool": {"driver": {"semanticVersion": version}}, "results": []}]}
        (scans / "harbor.sarif").write_text(json.dumps(sarif), encoding="utf-8")
        (scans / "harbor.cdx.json").write_text(json.dumps(cbom(self.clone, SOURCES, version)), encoding="utf-8")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        (scans / "binary.sha256").write_text(digest + "\n", encoding="utf-8")
        return binary, scans

    def draw(self):
        """Records what the draw of score.py finds new."""
        later, earlier = (json.loads((scans / "harbor.cdx.json").read_text(encoding="utf-8"))
                          for _, scans in (self.later, self.earlier))
        calls = [call for verdict in ("fine", "unknown") for call in score.rated_calls(later, verdict)]
        rows = [dict(call, project="harbor", build="9.9.9", earlier="9.9.8", change="new", id="0")
                for call in score.added(calls, later, earlier)]
        score.append_all([(self.labels / "changes.tsv", score.CHANGES_COLUMNS, rows)])

    def run_marks(self, *argv, scanner=stand_in):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(marks, "scan", scanner):
            code = marks.main(["--projects", str(self.projects), "--labels", str(self.labels), *map(str, argv)])
        return code, out.getvalue(), err.getvalue()

    def list(self, later=None, earlier=None, scanner=stand_in):
        later, earlier = later or self.later, earlier or self.earlier
        return self.run_marks("list", "harbor", "--binary", later[0], "--scans", later[1], "--earlier-binary",
                              earlier[0], "--earlier", earlier[1], "--clones", self.root / "clones", scanner=scanner)

    def rows(self):
        return score.read_tsv(self.labels / "marks.tsv", marks.COLUMNS)

    def write(self, rows):
        text = ["\t".join(marks.COLUMNS), *("\t".join(row[column] for column in marks.COLUMNS) for row in rows)]
        (self.labels / "marks.tsv").write_text("\n".join(text) + "\n", encoding="utf-8", newline="\n")

    def test_a_call_is_listed_when_it_is_new_or_its_mark_changed_or_is_unclear(self):
        code, out, err = self.list()
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "harbor: 16 calls, 13 to read, 3 with an unclear mark\n")
        rows = self.rows()
        self.assertEqual(rows[0], dict.fromkeys(marks.COLUMNS, "") | {
            "project": "harbor", "build": "9.9.9", "earlier": "9.9.8", "change": "compared"})
        listed = sorted((row["change"], row["path"][len(MAIN):], row["line"], row["algorithm"], row["mark"],
                         row["before"], row["name"]) for row in rows[1:])
        # The alert and the call in test code are left out, and so are the
        # calls marked alike in both builds.
        self.assertEqual(listed, [
            ("mark", "Chest.java", "2", "AES key", "default", "plain", "-"),
            ("mark", "Rare.java", "2", "BLAKE2b", "default", "plain", "-"),
            ("mark", "Shared.java", "3", "SHA-256", "default", "plain", "-"),
            ("mark", "Shared.java", "4", "SHA-256", "default", "plain", "-"),
            ("mark", "Turned.java", "2", "SHA-256", "default", "plain", "-"),
            ("mark", "Wire.java", "2", "TLS 1.3", "default", "plain", "-"),
            ("new", "Both.java", "3", "SHA-512", "unclear", "", "-"),
            # The draw takes neither, so their names are read here.
            ("new", "Chest.java", "3", "3DES key", "plain", "", ""),
            ("new", "Far.java", "2", "SHA-512", "default", "", "-"),
            ("new", "Wire.java", "3", "TLS 1.2", "plain", "", ""),
            ("unclear", "Held.java", "3", "SHA-384", "unclear", "unclear", "-"),
            ("unclear", "Pair.java", "2", "SHA-224", "default", "unclear", "-"),
            ("unclear", "Pair.java", "3", "SHA3-256", "unclear", "default", "-"),
        ])
        self.assertEqual({row["sarif_rule"] for row in rows[1:]}, {"fine", "unknown", "weak-now"})
        self.assertEqual({row["should"] + row["note"] for row in rows}, {""})

    def test_the_clone_is_left_as_it_was(self):
        self.assertEqual(self.list()[0], 0)
        self.assertEqual(git(self.clone, "status", "--porcelain", "--ignored"), "")

    def test_the_other_calls_are_back_in_the_copy_after_each_look(self):
        seen = []

        def scanner(binary, root, path):
            if root != self.clone:
                seen.append((root / path).read_text(encoding="utf-8").count("getInstanc_"))
            return stand_in(binary, root, path)

        self.assertEqual(self.list(scanner=scanner)[0], 0)
        # Three calls share a mark, in two builds: two are hidden each time.
        self.assertEqual(seen, [2] * 6)

    def test_a_project_is_listed_once_for_a_build(self):
        self.assertEqual(self.list()[0], 0)
        before = self.rows()
        code, _, err = self.list()
        self.assertEqual((code, err), (1, "error: harbor is already listed for 9.9.9\n"))
        self.assertEqual(self.rows(), before)

    def test_a_binary_that_did_not_make_the_scans_is_refused(self):
        for later, earlier in (((self.earlier[0], self.later[1]), None), (None, (self.later[0], self.earlier[1]))):
            code, _, err = self.list(later, earlier)
            self.assertEqual(code, 1)
            self.assertIn("did not make the scans", err)
        self.assertFalse(self.labels.exists())

    def test_the_earlier_build_must_be_older(self):
        for later, build in ((self.earlier, "9.9.8"), (self.later, "9.9.9")):
            code, _, err = self.list(later, self.later)
            self.assertEqual(code, 1)
            self.assertIn(f"not older than {build}", err)

    def test_a_clone_with_changes_or_at_another_commit_is_refused(self):
        extra = self.clone / "Extra.java"
        extra.write_text("class Extra {}\n", encoding="utf-8")
        self.assertIn("has changes", self.list()[2])
        git(self.clone, "add", ".")
        git(self.clone, "commit", "-q", "-m", "another")
        self.assertIn(" is at ", self.list()[2])

    def test_a_project_that_is_not_listed_is_refused(self):
        self.projects.write_text("name\trole\turl\tcommit\ttests\n", encoding="utf-8")
        self.assertIn("harbor is not in", self.list()[2])

    def test_a_name_the_file_alone_does_not_give_leaves_the_mark_unclear(self):
        def scanner(binary, root, path):
            return cbom(root, [path], "9.9.8")

        code, _, err = self.list(scanner=scanner)
        self.assertEqual(code, 0, err)
        far = [(row["change"], row["mark"]) for row in self.rows() if row["path"] == MAIN + "Far.java"]
        self.assertEqual(far, [("new", "unclear")])

    def test_the_binary_run_is_the_file_given_and_not_one_on_the_path(self):
        ran = set()

        def scanner(binary, root, path):
            ran.add(binary)
            return stand_in(binary, root, path)

        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        later, earlier = ((pathlib.Path(".") / binary.name, scans) for binary, scans in (self.later, self.earlier))
        code, _, err = self.list(later, earlier, scanner=scanner)
        self.assertEqual(code, 0, err)
        self.assertEqual(ran, {self.later[0].resolve(), self.earlier[0].resolve()})

    def test_the_count_wants_every_call_read_and_names_the_marks_that_are_off(self):
        self.assertIn("has no rows", self.run_marks("count")[2])
        self.assertEqual(self.list()[0], 0)
        code, _, err = self.run_marks("count")
        self.assertEqual(code, 1)
        self.assertIn("13 calls not read yet, first harbor", err)
        # Without this one, the calls listed as unclear are fewer than those
        # whose mark is.
        rows = [row for row in self.rows() if row["algorithm"] != "SHA-224"]
        for row in rows[1:]:
            name = row["path"][len(MAIN):]
            row["should"] = {"Turned.java": "plain", "Rare.java": "uncertain", "Chest.java": "plain"}.get(name, "default")
            row["name"] = row["name"] or ("right" if name == "Wire.java" else "")
        self.write(rows)
        self.draw()
        # The mark of the new key is read, and its name is not.
        self.assertIn(f"1 call not read yet, first harbor {MAIN}Chest.java:3", self.run_marks("count")[2])
        key = next(row for row in rows if not row["name"] and row["change"] != "compared")
        for name, wrong, fault in (
            ("right", 0, None),
            ("uncertain", 1, "is a name that is not settled, which counts as wrong"),
            ("wrong", 1, "is not a name this call can have"),
        ):
            key["name"] = name
            self.write(rows)
            code, out, err = self.run_marks("count")
            self.assertEqual(code, 0, err)
            self.assertIn(f"| harbor | 9.9.9 | 9.9.8 | 12 | 4 | 6 | 3 | 1 | 3 | {wrong} |\n", out)
            self.assertEqual(sorted(out.split(" |\n\n")[1].splitlines()), [
                f"- harbor at 9.9.9, `{MAIN}Chest.java` line 2: AES key is marked default, and should be plain",
                *([f"- harbor at 9.9.9, `{MAIN}Chest.java` line 3: 3DES key {fault}"] if fault else []),
                f"- harbor at 9.9.9, `{MAIN}Turned.java` line 2: SHA-256 is marked default, and should be plain",
                f"- harbor at 9.9.9, `{MAIN}Wire.java` line 3: TLS 1.2 is marked plain, and should be default",
            ])

    def read_all(self):
        """The rows of `list`, each read and with nothing wrong."""
        self.assertEqual(self.list()[0], 0)
        rows = self.rows()
        for row in rows[1:]:
            row["should"] = "default" if row["mark"] == "default" else "plain"
            row["name"] = row["name"] or "right"
        self.write(rows)
        return rows

    def test_a_new_name_is_left_to_the_draw_only_when_the_draw_has_it(self):
        rows = self.read_all()
        refused = "has name '-', but changes.tsv does not list the call as new"
        # Without a draw, no name is left to it.
        self.assertIn(refused, self.run_marks("count")[2])
        self.draw()
        code, out, err = self.run_marks("count")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.endswith("| 0 | 0 | 0 |\n"), out)
        for file, line in (("Chest.java", "3"), ("Wire.java", "3")):
            row = next(row for row in rows if (row["path"], row["line"]) == (MAIN + file, line))
            row["name"] = "-"
            self.write(rows)
            code, out, err = self.run_marks("count")
            self.assertEqual((code, out), (1, ""))
            self.assertIn(f"harbor {MAIN}{file}:3 {refused}", err)
            row["name"] = "right"
        # A draw against another build, or of another change, is not this one.
        changes = self.labels / "changes.tsv"
        text = changes.read_text(encoding="utf-8")
        self.write(rows)
        for old, new in (("9.9.8", "9.9.7"), ("\tnew\t", "\tlost\t")):
            changes.write_text(text.replace(old, new), encoding="utf-8", newline="\n")
            self.assertIn(refused, self.run_marks("count")[2])

    def test_a_row_that_no_comparison_covers_is_refused(self):
        self.read_all()
        self.draw()
        for column, value in (("project", "haven"), ("build", "9.9.10"), ("earlier", "9.9.7")):
            rows = self.rows()
            rows[-1][column] = value
            self.write(rows)
            code, out, err = self.run_marks("count")
            self.assertEqual((code, out), (1, ""))
            self.assertIn(f"has no `compared` row for {rows[-1]['build']} and {rows[-1]['earlier']}", err)
            self.labels.joinpath("marks.tsv").unlink()
            self.read_all()

    def test_a_row_that_is_there_twice_is_refused(self):
        rows = self.read_all()
        self.draw()
        key = next(row for row in rows if row["algorithm"] == "3DES key")
        for extra, message in (
            (key | {"name": "wrong"}, f"harbor {MAIN}Chest.java:3: 3DES key is there twice"),
            (rows[0], "harbor at 9.9.9 is compared twice"),
            (rows[0] | {"earlier": "9.9.7"}, "harbor at 9.9.9 is compared twice"),
        ):
            self.write([*rows, extra])
            code, out, err = self.run_marks("count")
            self.assertEqual((code, out), (1, ""))
            self.assertIn(message, err)
        # Another name of the same call is a row of its own.
        self.write([*rows, key | {"algorithm": "AES key"}])
        code, out, err = self.run_marks("count")
        self.assertEqual(code, 0, err)
        self.assertIn("| harbor | 9.9.9 | 9.9.8 | 14 | 5 |", out)

    def test_each_comparison_is_counted_by_itself(self):
        rows = self.read_all()
        self.draw()
        key = next(row for row in rows if row["algorithm"] == "3DES key")
        self.write([*rows, rows[0] | {"project": "haven"}, key | {"project": "haven", "name": "wrong"}])
        code, out, err = self.run_marks("count")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[2:], [
            "| harbor | 9.9.9 | 9.9.8 | 13 | 4 | 6 | 3 | 0 | 0 | 0 |",
            "| haven | 9.9.9 | 9.9.8 | 1 | 1 | 0 | 0 | 0 | 0 | 1 |",
            "",
            f"- haven at 9.9.9, `{MAIN}Chest.java` line 3: 3DES key is not a name this call can have",
        ])

    def test_the_count_refuses_values_it_does_not_know(self):
        self.assertEqual(self.list()[0], 0)
        for column in ("change", "mark", "should", "name"):
            rows = self.rows()
            rows[1][column] = "maybe"
            self.write(rows)
            self.assertIn(f"has {column} 'maybe'", self.run_marks("count")[2])
            self.labels.joinpath("marks.tsv").unlink()
            self.assertEqual(self.list()[0], 0)


class MarkTest(unittest.TestCase):
    CALL = {"path": "A.java", "line": 2, "symbol": "Digest.getInstance", "algorithm": "SHA-256"}

    def test_a_call_in_two_components_that_disagree_has_no_clear_mark(self):
        def listed(confidence):
            return {
                "type": "cryptographic-asset", "name": "SHA-256", "cryptoProperties": {"assetType": "algorithm"},
                "properties": [{"name": "shorline:confidence", "value": confidence},
                               {"name": "shorline:verdict", "value": "fine"}],
                "evidence": {"occurrences": [{"location": "A.java", "line": 2, "symbol": "Digest.getInstance",
                                              "additionalContext": "Digest.getInstance(name)"}]},
            }

        both = {"components": [listed("default"), listed("high")]}
        self.assertEqual(marks.mark(both, self.CALL), (marks.UNCLEAR, []))
        # A call that Shorline cannot name has no mark.
        self.assertEqual(marks.unalerted({"components": [listed("medium")]}, {"tests": []}), {})
        self.assertEqual(list(marks.unalerted(both, {"tests": []})), [marks.place(self.CALL)])

    def renamed(self, source, line, symbol="Digest.getInstance"):
        return marks.renamed(source, [("A.java", line, symbol, True)])

    def test_another_call_is_renamed_where_it_stands(self):
        for call, line in (
            ("Digest.getInstance_(1)", 1),
            ("org.tide.Digest . getInstance_ (1)", 1),
            ("Digest /* a * b */ // c\r\n    .getInstance_\n    (1)", 1),
            ("\n\nDigest\n\n\n\n\n\n\n\n.getInstance_(1)", 3),
        ):
            text = "a();\n" * 3 + "b = {" * (line == 1) + call + "};\nDigest.getInstance(2);\n"
            source = text.replace("getInstance_", "getInstance")
            self.assertEqual(self.renamed(source, line + 3), text.replace("getInstance_", "getInstanc_"))
        for call in ("new Tide_()", "new org.Tide_ ()", "new\n  org.\n  Tide_\n  ()"):
            source = call.replace("Tide_", "Tide")
            self.assertEqual(self.renamed(source, 1, "new Tide"), call.replace("Tide_", "Tid_"))

    def test_a_call_of_something_else_is_left_alone(self):
        for source in ("getInstance(1);", "Harbor.getInstance(1);", "Harbor  .getInstance(1);", "MyDigest.getInstance(1);",
                       "Digest.getInstances(1);", "x.\nDigest.getInstance;", "\nDigest.getInstance(1);"):
            self.assertIsNone(self.renamed(source, 1), source)
        for source in ("Tide();", "renew Tide();", "new Tides();", "new MyTide();", "new Tide.Low();"):
            self.assertIsNone(self.renamed(source, 1, "new Tide"), source)
        self.assertIsNone(self.renamed("Digest.getInstance(1);\n", 9))
        self.assertEqual(self.renamed("getInstance(1); Digest.getInstance(2);\n", 1),
                         "getInstance(1); Digest.getInstanc_(2);\n")

    def test_every_other_call_on_a_line_is_renamed_and_nothing_below(self):
        source = "Digest.getInstance(1); Digest.getInstance(2); Tls.getInstance(3);\nDigest.getInstance(4);\n"
        others = [("A.java", 1, "Digest.getInstance", True), ("A.java", 1, "Tls.getInstance", True)]
        self.assertEqual(marks.renamed(source, others),
                         "Digest.getInstanc_(1); Digest.getInstanc_(2); Tls.getInstanc_(3);\nDigest.getInstance(4);\n")

    def test_lines_are_counted_as_shorline_counts_them(self):
        # Two of these characters hold the byte 0x85, a line end to Python.
        text = "// \u5168\u90e8\u516c\u5f00 \x0c \x0b \x1c\r\n"
        source = (text + "Digest.getInstance(1);\nDigest.getInstance(2);\n").encode("utf-8").decode("latin-1")
        self.assertEqual(self.renamed(source, 3), source.replace("getInstance(2)", "getInstanc_(2)"))

    def test_a_long_chain_of_names_takes_no_long_time(self):
        source = "a /**/ . " * 20_000
        started = time.monotonic()
        self.assertIsNone(self.renamed(source, 1))
        # A tenth of a second, where it took minutes without the limit.
        self.assertLess(time.monotonic() - started, 20)

    def test_a_call_that_cannot_be_told_from_its_neighbors_stays_unclear(self):
        copy = marks.Copy(None, None)
        for other in (("A.java", 2, "Digest.getInstance", True), ("A.java", 9, "A.OWN", False)):
            self.assertEqual(copy.mark_alone(None, self.CALL, [other]), marks.UNCLEAR)

    def test_a_call_with_two_names_has_a_mark_for_each(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            (root / "A.java").write_text(
                'class A {\n    Object a = Digest.getInstance("SHA-256"), b = Digest.getInstance(/*both*/"SHA-512");\n}\n')
            both = cbom(root, ["A.java"], "9.9.8")
        self.assertEqual(marks.mark(both, self.CALL), (marks.PLAIN, []))
        self.assertEqual(marks.mark(both, self.CALL | {"algorithm": "SHA-512"}), (marks.DEFAULT, []))

    def test_a_mark_stays_unclear_when_a_neighbor_is_not_found(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            (root / "A.java").write_text('class A {\n    Object a = Digest.getInstance("SHA-256");\n}\n')
            copy = marks.Copy(None, root)
            copy.made = True
            with mock.patch.object(marks, "scan", side_effect=AssertionError("nothing to scan")):
                found = copy.mark_alone(None, self.CALL, [("A.java", 2, "Other.getInstance", True)])
        self.assertEqual(found, marks.UNCLEAR)

    def test_the_scan_leaves_out_every_file_but_one(self):
        done = subprocess.CompletedProcess([], 0, b"{}", b"")
        with mock.patch.object(marks.subprocess, "run", return_value=done) as run:
            self.assertEqual(marks.scan("shorline", "clone", "a [b]/C.java"), {})
        self.assertEqual(run.call_args.args[0], [
            "shorline", "scan", "clone", "--exclude", "*.java", "--exclude", "!/a [[]b[]]/C.java", "--cbom", "-"])

    def test_a_scan_that_fails_stops_the_list(self):
        for code, out, message in ((2, b"", "exited with 2: no such folder"), (0, b"table", "gave no CBOM")):
            done = subprocess.CompletedProcess([], code, out, b"no such folder\n")
            with mock.patch.object(marks.subprocess, "run", return_value=done), \
                    self.assertRaisesRegex(score.Problem, message):
                marks.scan("shorline", "clone", "A.java")


@unittest.skipUnless(SHORLINE, "SHORLINE names no binary")
class ScannerTest(unittest.TestCase):
    """What the stand-in cannot show: that Shorline takes the patterns, and
    lists and marks calls as marks.py expects."""

    ODD = "a [b]{c}/#x !y/Tides.java"
    SOURCES = {
        "Names.java": 'class Names {\n    static final String TIDE = "SHA-512", LOCK = "AES";\n}\n',
        ODD: (
            "import java.security.MessageDigest;\n"
            "import javax.net.ssl.SSLContext;\n"
            "// \u5168\u90e8\u516c\u5f00\n"
            "class Tides {\n"
            '    Object a() throws Exception { return MessageDigest.getInstance("SHA-256"); }\n'
            "    Object b(String name) throws Exception {\n"
            '        if (name == null) name = "SHA-256";\n'
            "        return MessageDigest\n"
            "            .getInstance(name);\n"
            "    }\n"
            "    Object c() throws Exception {\n"
            '        return new Object[] {MessageDigest.getInstance(Names.TIDE), MessageDigest.getInstance("SHA-256")};\n'
            "    }\n"
            "    Object d(String name) throws Exception {\n"
            '        if (name == null) name = "TLSv1.3";\n'
            "        return SSLContext.getInstance(name);\n"
            "    }\n"
            "    Object e(byte[] key) { return new javax.crypto.spec.SecretKeySpec(key, Names.LOCK); }\n"
            "}\n"
        ),
        # The unknown name that `b` passes makes line 4 a default. It stands
        # on the line of the call that is hidden to look at line 4.
        "Own.java": (
            "import java.security.MessageDigest;\n"
            "class Own {\n"
            "    private static MessageDigest getInstance(String name) throws Exception {\n"
            "        return MessageDigest.getInstance(name);\n"
            "    }\n"
            '    Object a() throws Exception { return getInstance("SHA-256"); }\n'
            "    Object b(String name) throws Exception {\n"
            '        return new Object[] {getInstance(name), MessageDigest.getInstance("SHA-256")};\n'
            "    }\n"
            "}\n"
        ),
    }

    def test_each_call_gets_its_own_mark(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = pathlib.Path(folder)
            clone = folder / "clone"
            for path, text in self.SOURCES.items():
                (clone / path).parent.mkdir(parents=True, exist_ok=True)
                (clone / path).write_text(text, encoding="utf-8", newline="\n")
            git(clone, "init", "-q")
            git(clone, "add", ".")
            binary = pathlib.Path(SHORLINE).resolve()
            scanned = subprocess.run([str(binary), "scan", str(clone), "--cbom", "-"], capture_output=True, check=True)
            calls = marks.unalerted(json.loads(scanned.stdout), {"tests": []})
            found = marks.marks(calls.values(), binary, clone, folder / "copy")
        self.assertEqual({at[1:]: mark for at, mark in found.items() if at[0] == "Own.java"}, {
            (4, "MessageDigest.getInstance", "SHA-256"): "default",
            (8, "MessageDigest.getInstance", "SHA-256"): "plain",
        })
        self.assertEqual({at[1:]: mark for at, mark in found.items() if at[0] == self.ODD}, {
            (5, "MessageDigest.getInstance", "SHA-256"): "plain",
            (8, "MessageDigest.getInstance", "SHA-256"): "default",
            (12, "MessageDigest.getInstance", "SHA-256"): "plain",
            (12, "MessageDigest.getInstance", "SHA-512"): "plain",
            (16, "SSLContext.getInstance", "TLS 1.3"): "default",
            (18, "new SecretKeySpec", "AES key"): "plain",
        })


if __name__ == "__main__":
    unittest.main()
