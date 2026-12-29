#!/usr/bin/env python3
"""Tests for score.py, on a small made-up project. Run: python3 test_score.py"""

import contextlib
import hashlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import score  # noqa: E402

SOURCES = {
    "src/main/java/org/harborline/Seal.java": (
        "package org.harborline;\n"
        "import java.security.Signature;\n"
        "class Seal {\n"
        "    Signature make() throws Exception {\n"
        "        return Signature.getInstance(\"SHA256withRSA\");\n"
        "    }\n"
        "}\n"
    ),
    "src/main/java/org/harborline/Ledger.java": (
        "package org.harborline;\n"
        "import java.security.MessageDigest;\n"
        "class Ledger {\n"
        "    static final String HASH = \"SHA-256\";\n"
        "    MessageDigest old() throws Exception { return MessageDigest.getInstance(\"SHA-1\"); }\n"
        "    MessageDigest now() throws Exception {\n"
        "        return MessageDigest.getInstance(\"SHA-256\");\n"
        "    }\n"
        "}\n"
    ),
    "src/main/java/org/harborline/Vault.java": (
        "package org.harborline;\n"
        "import java.security.KeyStore;\n"
        "class Vault {\n"
        "    KeyStore open() throws Exception { return KeyStore.getInstance(\"PKCS12\"); }\n"
        "}\n"
    ),
    "src/main/java/org/harborline/Plain.java": "package org.harborline;\nclass Plain {}\n",
    "src/test/java/org/harborline/SealTest.java": (
        "package org.harborline;\n"
        "import java.security.Signature;\n"
        "class SealTest {\n"
        "    void test() throws Exception {\n"
        "        Signature.getInstance(\"SHA256withRSA\");\n"
        "        java.security.MessageDigest.getInstance(\"SHA-256\");\n"
        "    }\n"
        "}\n"
    ),
    "bench/Speed.java": "class Speed { Object c = javax.crypto.Cipher.getInstance(\"AES\"); }\n",
    ".github/tools/Stamp.java": "class Stamp { Object d = java.security.MessageDigest.getInstance(\"MD5\"); }\n",
}


def component(name, verdict, rules, places, confidence="high"):
    return {
        "type": "cryptographic-asset",
        "name": name,
        "properties": (
            [{"name": "shorline:confidence", "value": confidence},
             {"name": "shorline:verdict", "value": verdict}]
            + [{"name": "shorline:rule", "value": rule} for rule in rules]
        ),
        "evidence": {"occurrences": [
            {"location": path, "line": line, "symbol": symbol, "additionalContext": snippet}
            for path, line, symbol, snippet in places
        ]},
    }


SEAL = "src/main/java/org/harborline/Seal.java"
LEDGER = "src/main/java/org/harborline/Ledger.java"
VAULT = "src/main/java/org/harborline/Vault.java"
SEAL_TEST = "src/test/java/org/harborline/SealTest.java"
PLAIN = "src/main/java/org/harborline/Plain.java"

CBOM = {
    "metadata": {"tools": {"components": [{"type": "application", "name": "shorline", "version": "9.9.9"}]}},
    "components": [
        {"type": "library", "name": "bcprov-jdk18on"},
        component("SHA256withRSA", "quantum-vulnerable", ["java/jca/signature"], [
            (SEAL, 5, "Signature.getInstance", 'return Signature.getInstance("SHA256withRSA");'),
            (SEAL_TEST, 5, "Signature.getInstance", 'Signature.getInstance("SHA256withRSA");'),
        ]),
        component("SHA-1", "weak-now", ["java/jca/message-digest"], [
            (LEDGER, 5, "MessageDigest.getInstance", 'return MessageDigest.getInstance("SHA-1");'),
        ]),
        component("SHA-256", "fine", ["java/jca/message-digest", "java/name-constant"], [
            (LEDGER, 4, "Ledger.HASH", 'static final String HASH = "SHA-256";'),
            (LEDGER, 7, "MessageDigest.getInstance", 'return MessageDigest.getInstance("SHA-256");'),
            (SEAL_TEST, 6, "MessageDigest.getInstance", 'java.security.MessageDigest.getInstance("SHA-256");'),
        ]),
    ],
}


def result(rule_id, path, line, rule, algorithm, default=False):
    note = " It is a default: code elsewhere can pick another algorithm." if default else ""
    return {
        "ruleId": rule_id,
        "message": {"text": f"{algorithm} is weak or quantum-vulnerable.{note}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": line},
        }}],
        "properties": {"shorline:rule": rule, "shorline:algorithm": algorithm},
    }


SARIF = {"runs": [{
    "tool": {"driver": {"name": "Shorline", "semanticVersion": "9.9.9"}},
    "results": [
        result("quantum-vulnerable/rsa", SEAL, 5, "java/jca/signature", "SHA256withRSA"),
        result("weak-now/sha-1", LEDGER, 5, "java/jca/message-digest", "SHA-1"),
        result("quantum-vulnerable/rsa", SEAL_TEST, 5, "java/jca/signature", "SHA256withRSA"),
    ],
}]}


def git(directory, *args):
    return subprocess.run(
        ["git", "-C", str(directory), "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = score.main([str(arg) for arg in argv])
    return code, out.getvalue(), err.getvalue()


def write_tsv(path, columns, rows):
    path.write_text("\t".join(columns) + "\n" + "".join("\t".join(row) + "\n" for row in rows),
                    encoding="utf-8", newline="\n")


def sha(path, text=True):
    """The SHA-256 the receipt gives: a text file's with CRLF read as LF."""
    data = path.read_bytes()
    return hashlib.sha256(data.replace(b"\r\n", b"\n") if text else data).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.clones = self.root / "clones"
        clone = self.clones / "harbor"
        for path, text in SOURCES.items():
            (clone / path).parent.mkdir(parents=True, exist_ok=True)
            (clone / path).write_text(text, encoding="utf-8")
        git(clone, "init", "-q")
        git(clone, "add", ".")
        git(clone, "commit", "-q", "-m", "fixture")
        commit = self.commit = git(clone, "rev-parse", "HEAD")
        self.projects = self.root / "projects.tsv"
        self.projects.write_text(
            "# a made-up project\nname\trole\turl\tcommit\ttests\n"
            f"harbor\tfirst\thttps://example.invalid/harbor\t{commit}\tbench/\n",
            encoding="utf-8", newline="\n",
        )
        self.scans = self.scan_folder("scans", "9.9.9", "ab" * 32)
        self.labels = self.root / "labels"

    def scan_folder(self, name, build, binary):
        """A folder of one build's scans, as run.sh writes it."""
        folder = self.root / name
        folder.mkdir()
        for file, document in (("harbor.sarif", SARIF), ("harbor.cdx.json", CBOM)):
            (folder / file).write_text(json.dumps(document).replace("9.9.9", build), encoding="utf-8")
        (folder / "binary.sha256").write_text(binary + "\n", encoding="utf-8")
        (folder / "version.txt").write_text(f"shorline {build}\n", encoding="utf-8")
        return folder

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def common(self, labels=None):
        return ["--projects", self.projects, "--labels", labels or self.labels]

    def draw(self, labels=None):
        return run(*self.common(labels), "draw", "harbor", "--scans", self.scans, "--clones", self.clones)

    def rows(self, name):
        text = (self.labels / name).read_text(encoding="utf-8").splitlines()
        header = text[0].split("\t")
        return [dict(zip(header, line.split("\t"))) for line in text[1:]]


class DrawTest(Fixture):
    def test_the_draw_splits_calls_by_group_and_leaves_out_constants_and_tests(self):
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        groups = sorted((row["group"], row["path"], row["line"]) for row in self.rows("precision.tsv"))
        self.assertEqual(groups, [
            ("alert", LEDGER, "5"),
            ("alert", SEAL, "5"),
            ("alert-test", SEAL_TEST, "5"),
            ("fine", LEDGER, "7"),
        ])
        symbols = {row["line"]: row["symbol"] for row in self.rows("precision.tsv") if row["path"] == LEDGER}
        self.assertEqual(symbols, {"5": "MessageDigest.getInstance", "7": "MessageDigest.getInstance"})
        self.assertEqual(len(self.rows("second-precision.tsv")), 1)
        files = sorted((row["group"], row["path"], row["candidates"]) for row in self.rows("files.tsv"))
        self.assertEqual(files, [("likely", LEDGER, "2"), ("likely", SEAL, "2"), ("other", VAULT, "1")])
        self.assertEqual(len(self.rows("second-files.tsv")), 1)
        self.assertFalse((self.labels / "changes.tsv").exists())

    def test_a_project_is_drawn_once_and_the_same_way_each_time(self):
        self.draw()
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("already drawn", err)
        other = self.root / "again"
        self.draw(other)
        for name in ("precision.tsv", "files.tsv", "second-precision.tsv", "second-files.tsv"):
            self.assertEqual((self.labels / name).read_bytes(), (other / name).read_bytes(), name)

    def test_weak_now_calls_the_draw_leaves_get_a_row_of_their_own(self):
        with mock.patch.object(score, "ALERTS_OUTSIDE_TESTS", 0):
            code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        groups = sorted((row["group"], row["path"]) for row in self.rows("precision.tsv"))
        self.assertIn(("weak-now", LEDGER), groups)
        self.assertNotIn(SEAL, [path for group, path in groups if group in ("alert", "weak-now")])

    def test_a_missing_clone_or_scan_is_an_error_not_a_crash(self):
        shutil.move(str(self.clones / "harbor"), str(self.root / "elsewhere"))
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("is not a clone git can read", err)
        shutil.move(str(self.root / "elsewhere"), str(self.clones / "harbor"))
        (self.scans / "harbor.sarif").unlink()
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("harbor.sarif", err)

    def test_a_project_listed_twice_is_refused(self):
        text = self.projects.read_text(encoding="utf-8")
        self.projects.write_text(text + text.splitlines()[-1] + "\n", encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("harbor is listed more than once", err)

    def test_a_clone_with_changes_is_refused(self):
        (self.clones / "harbor" / "Extra.java").write_text("class Extra {}\n", encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("has changes", err)

    def test_a_clone_at_another_commit_is_refused(self):
        clone = self.clones / "harbor"
        (clone / "Plain2.java").write_text("class Plain2 {}\n", encoding="utf-8")
        git(clone, "add", ".")
        git(clone, "commit", "-q", "-m", "later")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("is at", err)

    def test_a_bad_label_file_stops_the_draw_before_it_writes_any(self):
        self.labels.mkdir()
        # A row whose empty fields at the end lost their tabs.
        (self.labels / "second-precision.tsv").write_text(
            "\t".join(score.SECOND_PRECISION_COLUMNS) + "\nabc\tother\t9.9.9\tX.java\t1\n",
            encoding="utf-8", newline="\n")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("line 2 has 5 fields, not 12; an editor that strips trailing whitespace", err)
        self.assertFalse((self.labels / "precision.tsv").exists())

    def test_a_label_file_that_cannot_be_opened_stops_the_draw_before_it_writes_any(self):
        real = open

        def locked(file, mode="r", *args, **kwargs):
            if "a" in mode and pathlib.Path(file).name == "second-precision.tsv":
                raise PermissionError(13, "Permission denied", str(file))
            return real(file, mode, *args, **kwargs)

        with mock.patch("builtins.open", locked):
            code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("a label file cannot be written", err)
        self.assertEqual((self.labels / "precision.tsv").read_bytes(), b"")
        # The file left empty does not stand in the way of the next draw.
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        other = self.root / "clean"
        self.draw(other)
        for name in ("precision.tsv", "files.tsv", "second-precision.tsv", "second-files.tsv"):
            self.assertEqual((self.labels / name).read_bytes(), (other / name).read_bytes(), name)

    def test_a_label_file_that_holds_only_a_byte_order_mark_gets_a_header(self):
        self.labels.mkdir()
        (self.labels / "second-precision.tsv").write_bytes(b"\xef\xbb\xbf")
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(score.read_tsv(self.labels / "second-precision.tsv", score.SECOND_PRECISION_COLUMNS)), 1)

    def test_an_error_names_the_line_of_the_file(self):
        text = self.projects.read_text(encoding="utf-8")
        self.projects.write_text(text + "broken\tfirst\n", encoding="utf-8", newline="\n")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("projects.tsv: line 4 has 2 fields", err)

    def test_a_constructor_written_with_its_package_reads_as_a_call(self):
        cbom = json.loads(json.dumps(CBOM))
        cbom["components"].append(component("SHA-512", "fine", ["java/bc/digest"], [
            (SEAL_TEST, 7, "new SHA512Digest", "new org.bouncycastle.crypto.digests.SHA512Digest()"),
        ]))
        (self.scans / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)

    def test_a_fine_call_named_as_a_default_is_drawn_and_one_not_named_is_not(self):
        cbom = json.loads(json.dumps(CBOM))
        cbom["components"].append(component("AES-CBC-NoPadding", "fine", ["java/jca/cipher"], [
            (PLAIN, 2, "Cipher.getInstance", "Cipher.getInstance(algorithm);"),
        ], confidence="default"))
        cbom["components"].append(component("unknown", "unknown", ["java/jca/cipher"], [
            (PLAIN, 2, "Cipher.getInstance", "Cipher.getInstance(other);"),
        ], confidence="medium"))
        (self.scans / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        fine = [row["algorithm"] for row in self.rows("precision.tsv") if row["group"] == "fine"]
        self.assertEqual(sorted(fine), ["AES-CBC-NoPadding", "SHA-256"])

    def test_a_retired_protocol_is_drawn_as_an_alert_with_its_symbol(self):
        cbom = json.loads(json.dumps(CBOM))
        protocol = component("TLS 1.1", "weak-now", ["java/jsse/ssl-context"], [
            (PLAIN, 3, "SSLContext.getInstance", 'SSLContext.getInstance("TLSv1.1")'),
        ])
        protocol["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.1"}}
        cbom["components"].append(protocol)
        # One that is not retired has no verdict to check, and is not drawn.
        current = component("TLS", "unknown", ["java/jsse/ssl-context"], [
            (PLAIN, 4, "SSLContext.getInstance", 'SSLContext.getInstance("TLS")'),
        ])
        current["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
        cbom["components"].append(current)
        sarif = json.loads(json.dumps(SARIF))
        sarif["runs"][0]["results"].append(
            result("weak-now/retired-tls", PLAIN, 3, "java/jsse/ssl-context", "TLS 1.1"))
        (self.scans / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        (self.scans / "harbor.sarif").write_text(json.dumps(sarif), encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        drawn = [
            (row["group"], row["path"], row["line"], row["symbol"], row["algorithm"], row["sarif_rule"])
            for row in self.rows("precision.tsv") if row["path"] == PLAIN
        ]
        self.assertEqual(
            drawn, [("alert", PLAIN, "3", "SSLContext.getInstance", "TLS 1.1", "weak-now/retired-tls")])

    def test_a_key_built_from_bytes_is_no_call_to_draw(self):
        cbom = json.loads(json.dumps(CBOM))
        key = component("AES key, 128 bits", "fine", ["java/jca/secret-key-spec"], [
            (PLAIN, 3, "new SecretKeySpec", "new SecretKeySpec(bytes, \"AES\")"),
        ])
        key["cryptoProperties"] = {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "secret-key", "size": 128},
        }
        cbom["components"].append(key)
        (self.scans / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 0, err)
        drawn = [row["algorithm"] for row in self.rows("precision.tsv")]
        self.assertNotIn("AES key, 128 bits", drawn)

    def test_a_constant_that_reads_as_a_call_stops_the_draw(self):
        cbom = json.loads(json.dumps(CBOM))
        cbom["components"].append(component("MD5", "weak-now", ["java/name-constant"], [
            (LEDGER, 2, "Ledger.digest", "MessageDigest digest(\"MD5\");"),
        ], confidence="low"))
        (self.scans / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, _, err = self.draw()
        self.assertEqual(code, 1)
        self.assertIn("a name constant reads as a call", err)


class NewFindingsTest(Fixture):
    """The findings of a scan that an earlier build's scan lacks."""

    def setUp(self):
        super().setUp()
        self.later = self.scan_folder("scans-later", "10.0.0", "cd" * 32)

    def write(self, folder, change):
        """Changes the folder's CBOM and SARIF file with `change`."""
        cbom, sarif = (json.loads((folder / name).read_text(encoding="utf-8"))
                       for name in ("harbor.cdx.json", "harbor.sarif"))
        change(cbom["components"], sarif["runs"][0]["results"])
        (folder / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        (folder / "harbor.sarif").write_text(json.dumps(sarif), encoding="utf-8")

    def draw_later(self, *more):
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", self.later, "--clones", self.clones,
                           "--earlier", self.scans, *more)
        self.assertEqual(code, 0, err)
        return sorted((row["group"], row["path"], row["line"], row["algorithm"], row["sarif_rule"])
                      for row in self.rows("precision.tsv")), err

    def changes(self):
        """The rows of changes.tsv, each new finding with the group that took it."""
        groups = {row["id"]: row["group"] for row in self.rows("precision.tsv")}
        rows = self.rows("changes.tsv")
        self.assertEqual({(row["project"], row["build"], row["earlier"]) for row in rows}, {("harbor", "10.0.0", "9.9.9")})
        return [(row["change"], groups.get(row["id"], row["id"]), row["path"], row["line"], row["algorithm"],
                 row["sarif_rule"]) for row in rows]

    def test_a_finding_the_earlier_scan_lacks_is_drawn_when_no_other_group_takes_it(self):
        def change(components, results):
            components.append(component("SHA-384", "fine", ["java/jca/message-digest"], [
                (VAULT, 5, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")], "default"))
            components.append(component("BLAKE2B", "unknown", ["java/jca/message-digest"], [
                (VAULT, 6, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            components.append(component("EC", "quantum-vulnerable", ["java/jca/key-factory"], [
                (VAULT, 7, "KeyFactory.getInstance", "KeyFactory.getInstance(NAME);")]))
            components.append(component("SHA-1", "weak-now", ["java/jca/message-digest"], [
                (VAULT, 8, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            results.append(result("quantum-vulnerable/ec", VAULT, 7, "java/jca/key-factory", "EC"))
            results.append(result("weak-now/sha-1", VAULT, 8, "java/jca/message-digest", "SHA-1"))

        self.write(self.later, change)
        with mock.patch.multiple(score, ALERTS_OUTSIDE_TESTS=0, ALERTS_IN_TESTS=0, FINE_OUTSIDE_TESTS=0):
            rows, err = self.draw_later()
        self.assertEqual(rows, [
            ("new", VAULT, "5", "SHA-384", "fine"),
            ("new", VAULT, "6", "BLAKE2B", "unknown"),
            ("new", VAULT, "7", "EC", "quantum-vulnerable/ec"),
            ("weak-now", LEDGER, "5", "SHA-1", "weak-now/sha-1"),
            ("weak-now", VAULT, "8", "SHA-1", "weak-now/sha-1"),
        ])
        self.assertIn("harbor: 4 findings outside test code that the scan of 9.9.9 lacks or marks otherwise, all drawn", err)
        self.assertIn("3 new", err)
        self.assertIn("harbor: 0 named findings of 9.9.9 that this scan lacks, test code included", err)
        # The record names the one that another group took too.
        self.assertEqual(self.changes(), [
            ("compared", "", "", "", "", ""),
            ("new", "new", VAULT, "7", "EC", "quantum-vulnerable/ec"),
            ("new", "weak-now", VAULT, "8", "SHA-1", "weak-now/sha-1"),
            ("new", "new", VAULT, "5", "SHA-384", "fine"),
            ("new", "new", VAULT, "6", "BLAKE2B", "unknown"),
        ])

    def test_a_new_finding_another_group_takes_is_drawn_once(self):
        self.write(self.later, lambda components, _: components.append(
            component("SHA-384", "fine", ["java/jca/message-digest"], [
                (VAULT, 5, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")])))
        rows, _ = self.draw_later()
        self.assertEqual([row[0] for row in rows if row[1] == VAULT], ["fine"])
        self.assertEqual(self.changes()[1:], [("new", "fine", VAULT, "5", "SHA-384", "fine")])

    def test_a_new_finding_in_test_code_a_protocol_and_a_call_with_no_name_are_not_new_findings(self):
        def change(components, _):
            components.append(component("SHA-384", "fine", ["java/jca/message-digest"], [
                (SEAL_TEST, 9, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            components.append(component("BLAKE2B", "unknown", ["java/jca/message-digest"], [
                (SEAL_TEST, 10, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            protocol = component("TLS 1.3", "unknown", ["java/jsse/ssl-context"], [
                (VAULT, 5, "SSLContext.getInstance", "SSLContext.getInstance(NAME);")])
            components.append(dict(protocol, cryptoProperties={"assetType": "protocol"}))
            components.append(component("unknown", "unknown", ["java/jca/message-digest"], [
                (VAULT, 6, "MessageDigest.getInstance", "MessageDigest.getInstance(other);")], "medium"))

        self.write(self.later, change)
        rows, err = self.draw_later()
        self.assertNotIn("new", [row[0] for row in rows])
        self.assertIn("harbor: 0 findings outside test code that the scan of 9.9.9 lacks", err)
        # A comparison that finds nothing is on record too.
        self.assertEqual(self.changes(), [("compared", "", "", "", "", "")])

    def test_one_more_of_the_same_finding_on_a_line_is_one_new_finding(self):
        def twice(components, results):
            places = components[2]["evidence"]["occurrences"]
            places.append(dict(places[0], location=LEDGER, line=5))
            places.append(dict(places[0], location=LEDGER, line=5))
            results.append(dict(results[1]))
            results.append(dict(results[1]))

        def once(components, results):
            places = components[2]["evidence"]["occurrences"]
            places.append(dict(places[0]))
            results.append(dict(results[1]))

        self.write(self.scans, once)
        self.write(self.later, twice)
        _, err = self.draw_later()
        self.assertIn("harbor: 1 finding outside test code", err)
        # The last of them is the new one.
        later, earlier = (score.load_json(folder / "harbor.cdx.json") for folder in (self.later, self.scans))
        calls = [{"path": LEDGER, "line": 5, "algorithm": "SHA-1", "symbol": "MessageDigest.getInstance", "key": key}
                 for key in ("first", "second", "third")]
        self.assertEqual([call["key"] for call in score.added(calls, later, earlier)], ["third"])

    def test_an_alert_on_a_line_with_two_calls_is_told_by_its_algorithm(self):
        def change(components, results):
            components.append(component("EC", "quantum-vulnerable", ["java/jca/key-factory"], [
                (LEDGER, 5, "KeyFactory.getInstance", "KeyFactory.getInstance(NAME);")]))
            results.append(result("quantum-vulnerable/ec", LEDGER, 5, "java/jca/key-factory", "EC"))

        self.write(self.later, change)
        with mock.patch.multiple(score, ALERTS_OUTSIDE_TESTS=0, ALERTS_IN_TESTS=0, FINE_OUTSIDE_TESTS=0):
            rows, _ = self.draw_later()
        self.assertEqual([row[1:4] for row in rows if row[0] == "new"], [(LEDGER, "5", "EC")])

    def test_a_draw_that_needs_an_earlier_scan_stops_without_one(self):
        self.draw()
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", self.later, "--clones", self.clones)
        self.assertEqual(code, 1)
        self.assertIn("harbor has an earlier scan to compare with", err)
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", self.later, "--clones", self.clones,
                           "--earlier", self.later)
        self.assertEqual(code, 1)
        self.assertIn("--earlier holds a scan of 10.0.0, which is not older than 10.0.0", err)
        self.assertEqual({row["build"] for row in self.rows("precision.tsv")}, {"9.9.9"})

    def test_a_draw_that_takes_no_call_is_on_record_too(self):
        for folder in (self.scans, self.later):
            self.write(folder, lambda components, results: (components.clear(), results.clear()))
        rows, _ = self.draw_later()
        self.assertEqual(rows, [])
        self.assertEqual(self.changes(), [("compared", "", "", "", "", "")])
        draw = [*self.common(), "draw", "harbor", "--clones", self.clones, "--scans"]
        code, _, err = run(*draw, self.later, "--earlier", self.scans)
        self.assertEqual(code, 1)
        self.assertIn("harbor is already drawn for 10.0.0", err)
        # A later build has this one to compare with.
        code, _, err = run(*draw, self.scan_folder("scans-last", "11.0.0", "ef" * 32))
        self.assertEqual(code, 1)
        self.assertIn("harbor has an earlier scan to compare with", err)
        self.assertEqual(len(self.rows("changes.tsv")), 1)
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)

    def test_two_folders_given_the_wrong_way_round_are_refused(self):
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", self.scans, "--clones", self.clones,
                           "--earlier", self.later)
        self.assertEqual(code, 1)
        self.assertIn("--earlier holds a scan of 10.0.0, which is not older than 9.9.9", err)
        self.assertFalse((self.labels / "precision.tsv").exists())

    def test_an_alert_whose_mark_as_a_default_changed_is_a_new_finding(self):
        def mark(default):
            def change(_, results):
                results[1] = result("weak-now/sha-1", LEDGER, 5, "java/jca/message-digest", "SHA-1", default)
                results[2] = result("quantum-vulnerable/rsa", SEAL_TEST, 5, "java/jca/signature", "SHA256withRSA", default)
            return change

        cases = [(False, True, 1), (True, True, 0), (True, False, 1), (False, False, 0)]
        for number, (before, now, count) in enumerate(cases):
            self.labels = self.root / f"labels-{number}"
            self.write(self.scans, mark(before))
            self.write(self.later, mark(now))
            with mock.patch.multiple(score, ALERTS_OUTSIDE_TESTS=0, ALERTS_IN_TESTS=0, FINE_OUTSIDE_TESTS=0):
                rows, err = self.draw_later()
            self.assertIn(f"harbor: {count} finding", err)
            # The group for weak-now calls takes it first.
            self.assertEqual([row[:4] for row in rows], [("weak-now", LEDGER, "5", "SHA-1")])
            self.assertEqual(self.changes()[1:], [("mark", "weak-now", LEDGER, "5", "SHA-1", "weak-now/sha-1")] * count)
        # Drawn as new where no other group takes it.
        self.labels = self.root / "labels-new"
        self.write(self.later, lambda _, results: results.__setitem__(
            0, result("quantum-vulnerable/rsa", SEAL, 5, "java/jca/signature", "SHA256withRSA", True)))
        with mock.patch.multiple(score, ALERTS_OUTSIDE_TESTS=0, ALERTS_IN_TESTS=0, FINE_OUTSIDE_TESTS=0):
            rows, _ = self.draw_later()
        self.assertEqual([row[:4] for row in rows if row[0] == "new"], [("new", SEAL, "5", "SHA256withRSA")])
        self.assertIn(("mark", "new", SEAL, "5", "SHA256withRSA", "quantum-vulnerable/rsa"), self.changes())

    def test_a_finding_the_later_scan_lacks_is_listed_as_lost(self):
        def earlier(components, results):
            components.append(component("SHA-384", "fine", ["java/jca/message-digest"], [
                (VAULT, 5, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);"),
                (SEAL_TEST, 9, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")], "default"))
            components.append(component("BLAKE2B", "unknown", ["java/jca/message-digest"], [
                (VAULT, 6, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            components.append(component("EC", "quantum-vulnerable", ["java/jca/key-factory"], [
                (VAULT, 7, "KeyFactory.getInstance", "KeyFactory.getInstance(NAME);")]))
            results.append(result("quantum-vulnerable/ec", VAULT, 7, "java/jca/key-factory", "EC"))
            # A TLS context and a key built from bytes are read as a call's name is.
            components.append(dict(component("TLS 1.2", "unknown", ["java/jsse/ssl-context"], [
                (VAULT, 9, "SSLContext.getInstance", "SSLContext.getInstance(NAME);")]),
                cryptoProperties={"assetType": "protocol"}))
            components.append(dict(component("AES key", "fine", ["java/jca/secret-key-spec"], [
                (VAULT, 10, "new SecretKeySpec", "new SecretKeySpec(bytes, NAME);")], "default"),
                cryptoProperties={"assetType": "related-crypto-material"}))
            # Nothing named is lost with these: a call, a key and a TLS context with no name, and a constant.
            components.append(component("unknown", "unknown", ["java/jca/message-digest"], [
                (VAULT, 8, "MessageDigest.getInstance", "MessageDigest.getInstance(other);")], "medium"))
            components.append(dict(component("unknown key", "unknown", ["java/jca/secret-key-spec"], [
                (VAULT, 11, "new SecretKeySpec", "new SecretKeySpec(bytes, other);")], "medium"),
                cryptoProperties={"assetType": "related-crypto-material"}))
            components.append(dict(component("unknown protocol", "unknown", ["java/jsse/ssl-context"], [
                (VAULT, 12, "SSLContext.getInstance", "SSLContext.getInstance(other);")], "medium"),
                cryptoProperties={"assetType": "protocol"}))
            components.append(component("MD5", "weak-now", ["java/name-constant"], [
                (VAULT, 13, "Vault.NAME", 'static final String NAME = "MD5";')], "low"))
            components.append(component("SHA3-256", "fine", ["java/jca/message-digest", "java/name-constant"], [
                (VAULT, 14, "Vault.OTHER", 'static final String OTHER = "SHA3-256";'),
                (SEAL_TEST, 10, "MessageDigest.getInstance", "MessageDigest.getInstance(OTHER);")]))

        def later(components, _):
            # The same call under another name is one lost and one new.
            components.append(component("SHA-512", "fine", ["java/jca/message-digest"], [
                (VAULT, 5, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            # The call stays and its constant goes.
            components.append(component("SHA3-256", "fine", ["java/jca/message-digest"], [
                (SEAL_TEST, 10, "MessageDigest.getInstance", "MessageDigest.getInstance(OTHER);")]))
            # The same name on the same line of another file, or with another symbol, is another finding.
            components.append(component("SHA-384", "fine", ["java/jca/message-digest"], [
                (VAULT, 9, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
            components.append(component("EC", "quantum-vulnerable", ["java/jca/key-pair-generator"], [
                (VAULT, 7, "KeyPairGenerator.getInstance", "KeyPairGenerator.getInstance(NAME);")]))

        self.write(self.scans, earlier)
        self.write(self.later, later)
        _, err = self.draw_later()
        self.assertIn("harbor: 6 named findings of 9.9.9 that this scan lacks, test code included\n"
                      f"  lost: {VAULT}:5 SHA-384\n  lost: {SEAL_TEST}:9 SHA-384\n  lost: {VAULT}:6 BLAKE2B\n"
                      f"  lost: {VAULT}:7 EC\n  lost: {VAULT}:9 TLS 1.2\n  lost: {VAULT}:10 AES key\n", err)
        self.assertEqual(self.changes()[1:], [
            ("new", "fine", VAULT, "5", "SHA-512", "fine"),
            ("new", "fine", VAULT, "9", "SHA-384", "fine"),
            ("lost", "", VAULT, "5", "SHA-384", "fine"),
            ("lost", "", SEAL_TEST, "9", "SHA-384", "fine"),
            ("lost", "", VAULT, "6", "BLAKE2B", "unknown"),
            ("lost", "", VAULT, "7", "EC", "quantum-vulnerable"),
            ("lost", "", VAULT, "9", "TLS 1.2", "unknown"),
            ("lost", "", VAULT, "10", "AES key", "fine"),
        ])
        self.assertEqual({row["symbol"] for row in self.rows("changes.tsv") if row["change"] == "lost"},
                         {"MessageDigest.getInstance", "KeyFactory.getInstance", "SSLContext.getInstance", "new SecretKeySpec"})

    def test_one_less_of_the_same_finding_on_a_line_is_one_lost(self):
        def twice(components, _):
            places = components[2]["evidence"]["occurrences"]
            places.append(dict(places[0]))

        self.write(self.scans, twice)
        self.draw_later()
        self.assertEqual(self.changes()[1:], [("lost", "", LEDGER, "5", "SHA-1", "weak-now")])
        # The other way round nothing is lost.
        self.assertEqual(score.lost_findings(*(score.load_json(folder / "harbor.cdx.json")
                                               for folder in (self.scans, self.later))), [])

    def test_an_alert_that_the_cbom_names_otherwise_stops_the_draw(self):
        def alert(_, results):
            results.append(result("quantum-vulnerable/ec", LEDGER, 5, "java/jca/key-factory", "EC"))

        def both(components, results):
            alert(components, results)
            components.append(component("EC", "quantum-vulnerable", ["java/jca/key-factory"], [
                (LEDGER, 5, "KeyFactory.getInstance", "KeyFactory.getInstance(NAME);")]))

        # With no such call in either CBOM, and where only the other scan's CBOM lists it.
        for number, changes in enumerate(((alert, None), (alert, both))):
            folders = []
            for change, build in zip(changes, ("10.0.0", "9.9.9")):
                folders.append(self.scan_folder(f"case-{number}-{build}", build, "cd" * 32))
                if change:
                    self.write(folders[-1], change)
            self.labels = self.root / f"labels-{number}"
            code, _, err = run(*self.common(), "draw", "harbor", "--scans", folders[0], "--clones", self.clones,
                               "--earlier", folders[1])
            self.assertEqual(code, 1, number)
            self.assertIn(f"{LEDGER}:5: the scan reports EC, but its CBOM lists no such call there", err)
            self.assertFalse((self.labels / "precision.tsv").exists())

    def test_a_changed_mark_is_found_where_the_line_gains_a_call(self):
        """The alert's symbol is empty where the line has calls with several."""
        self.write(self.later, lambda components, results: (
            components.append(component("unknown", "unknown", ["java/jca/key-factory"], [
                (SEAL, 5, "KeyFactory.getInstance", "KeyFactory.getInstance(other);")], "medium")),
            results.__setitem__(0, result("quantum-vulnerable/rsa", SEAL, 5, "java/jca/signature", "SHA256withRSA", True)),
        ))
        with mock.patch.multiple(score, ALERTS_OUTSIDE_TESTS=0, ALERTS_IN_TESTS=0, FINE_OUTSIDE_TESTS=0):
            self.draw_later()
        self.assertEqual([(row["group"], row["symbol"]) for row in self.rows("precision.tsv") if row["path"] == SEAL],
                         [("new", "")])
        self.assertEqual(self.changes()[1:], [("mark", "new", SEAL, "5", "SHA256withRSA", "quantum-vulnerable/rsa")])

    def test_the_mark_is_the_text_that_shorline_writes(self):
        """A new wording would leave every alert unmarked, with no error."""
        source = pathlib.Path(score.__file__).resolve().parents[1] / "crates" / "shorline" / "src" / "sarif.rs"
        self.assertIn("{problem}" + score.DEFAULT_MARK, source.read_text(encoding="utf-8"))

    def test_one_more_or_one_less_of_an_alert_does_not_make_the_others_new(self):
        def call(default, key):
            return {"path": LEDGER, "line": 5, "algorithm": "SHA-1", "sarif_rule": "weak-now/sha-1",
                    "default": default, "key": key}

        cases = [
            ([False], [False, False], []),
            ([True], [True, False], []),
            ([True, False], [False], []),
            ([False, False], [False, True], ["1"]),
            ([True], [False], ["0"]),
            ([], [True], []),
        ]
        for before, now, expected in cases:
            calls = [call(default, str(number)) for number, default in enumerate(now)]
            found = score.remarked(calls, [call(default, "") for default in before])
            self.assertEqual([one["key"] for one in found], expected, (before, now))

    def test_an_unseen_project_is_compared_at_its_first_draw_and_pooled_apart(self):
        text = self.projects.read_text(encoding="utf-8")
        for role in score.UNSEEN_ROLES:
            with self.subTest(role=role):
                self.projects.write_text(
                    text.replace("\tfirst\t", f"\t{role}\t"), encoding="utf-8", newline="\n")
                code, _, err = self.draw()
                self.assertEqual(code, 1)
                self.assertIn("harbor has an earlier scan to compare with", err)
                named = score.read_projects(self.projects)
                self.assertEqual(score.pools(named), [(f"{role} projects", ["harbor"]), ("all new projects", [])])
        self.draw_later()

    def test_the_unseen_projects_of_two_releases_are_not_pooled_together(self):
        with self.projects.open("a", encoding="utf-8", newline="\n") as file:
            for name, role in (("quay", "unseen"), ("mole", "unseen-0.4.0")):
                file.write(f"{name}\t{role}\thttps://example.invalid/{name}\t{'1' * 40}\t-\n")
        self.assertEqual(score.pools(score.read_projects(self.projects)), [
            ("first projects", ["harbor"]),
            ("unseen projects", ["quay"]),
            ("unseen-0.4.0 projects", ["mole"]),
            ("all new projects", ["harbor"]),
        ])


class LikelyTest(Fixture):
    def test_the_count_takes_calls_and_leaves_out_imports_comments_tests_and_hidden_files(self):
        clone = self.clones / "harbor"
        (clone / PLAIN).write_text(
            "import org.bouncycastle.crypto.Digest;\n"
            "// Cipher.getInstance(name)\n"
            "/* Cipher.getInstance(name)\n"
            " * Cipher.getInstance(name) */\n"
            "class Plain { Object c = Cipher.getInstance(name), d = Mac.getInstance(name); }\n",
            encoding="utf-8")
        self.assertEqual(run(*self.common(), "likely", clone, "--tests", "bench/")[:2], (0, "4\n"))
        self.assertEqual(run(*self.common(), "likely", clone)[:2], (0, "5\n"))


class ScoreTest(Fixture):
    def label(self, second_label="correct", found_vault=False, mark_found_wrongly=False):
        self.draw()
        precision = self.rows("precision.tsv")
        for row in precision:
            if row["group"] == "fine":
                row.update(label="wrong", reason="algorithm", details="none")
            elif row["path"] == LEDGER:
                row.update(label="uncertain", details="right")
            else:
                row.update(label="correct", details="right")
        write_tsv(self.labels / "precision.tsv", score.PRECISION_COLUMNS,
                  [[row[c] for c in score.PRECISION_COLUMNS] for row in precision])
        code, _, err = run(*self.common(), "uncertain")
        self.assertEqual(code, 0, err)
        second = self.rows("second-precision.tsv")
        for row in second:
            row["label"] = second_label
        write_tsv(self.labels / "second-precision.tsv", score.SECOND_PRECISION_COLUMNS,
                  [[row[c] for c in score.SECOND_PRECISION_COLUMNS] for row in second])
        calls = {SEAL: "1", LEDGER: "2", VAULT: "0"}
        files = self.rows("files.tsv")
        for row in files:
            row["calls"] = calls[row["path"]]
        write_tsv(self.labels / "files.tsv", score.FILES_COLUMNS, [[row[c] for c in score.FILES_COLUMNS] for row in files])
        found = "no" if mark_found_wrongly else "yes"
        named = "no" if mark_found_wrongly else "yes"
        cause = "bug" if mark_found_wrongly else ""
        recall = [
            ["harbor", "9.9.9", SEAL, "5", "call", "Signature.getInstance", "SHA256withRSA", "yes", found, named, cause, ""],
            ["harbor", "9.9.9", LEDGER, "5", "call", "MessageDigest.getInstance", "SHA-1", "yes", "yes", "yes", "", ""],
            ["harbor", "9.9.9", LEDGER, "7", "call", "MessageDigest.getInstance", "SHA-256", "yes", "yes", "yes", "", ""],
            ["harbor", "9.9.9", VAULT, "4", "keystore", "KeyStore.getInstance", "PKCS12", "", "", "", "", ""],
        ]
        write_tsv(self.labels / "recall.tsv", score.RECALL_COLUMNS, recall)
        second_files = self.rows("second-files.tsv")
        for row in second_files:
            row["calls"] = calls[row["path"]]
        write_tsv(self.labels / "second-files.tsv", score.SECOND_FILES_COLUMNS, [[row[c] for c in score.SECOND_FILES_COLUMNS] for row in second_files])
        theirs = {row["path"] for row in second_files}
        write_tsv(self.labels / "second-recall.tsv", score.SECOND_RECALL_COLUMNS,
                  [[row[0], *row[2:7]] for row in recall if row[2] in theirs])

    def test_scores_count_the_second_label_of_an_uncertain_call(self):
        self.label()
        code, out, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        self.assertIn("| harbor | 9.9.9 | 2 | 2 | - | - |", out)
        self.assertIn("| harbor | 9.9.9 | 1 | 0 | - | - |", out)
        self.assertIn("| 9.9.9 | algorithm | 1 |", out)
        self.assertIn("| harbor | 9.9.9 | 3 | 3 | - | - | - | - |", out)
        self.assertIn("| 9.9.9 | keystore | 1 |", out)
        self.assertIn(f"| harbor | first | `{self.commit}` |", out)
        self.assertNotIn("warning", err)

    def test_a_row_of_a_project_not_listed_stops_the_score(self):
        self.label()
        path = self.labels / "recall.tsv"
        path.write_bytes(path.read_bytes().replace(b"harbor\t9.9.9\t" + SEAL.encode(), b"ghost\t9.9.9\t" + SEAL.encode()))
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 1)
        self.assertIn("recall.tsv: " + SEAL + " has project 'ghost'", err)

    def test_rows_go_on_a_line_of_their_own_after_a_last_line_with_no_break(self):
        self.draw()
        path = self.labels / "second-precision.tsv"
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        precision = self.rows("precision.tsv")
        for row in precision:
            row["label"] = "uncertain"
        write_tsv(self.labels / "precision.tsv", score.PRECISION_COLUMNS,
                  [[row[c] for c in score.PRECISION_COLUMNS] for row in precision])
        code, _, err = run(*self.common(), "uncertain")
        self.assertEqual(code, 0, err)
        rows = score.read_tsv(path, score.SECOND_PRECISION_COLUMNS)
        self.assertEqual(sorted(row["id"] for row in rows), sorted(row["id"] for row in precision))

    def test_blank_lines_in_a_label_file_are_skipped(self):
        self.label()
        path = self.labels / "recall.tsv"
        path.write_bytes(path.read_bytes() + b"\n\n")
        code, out, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn("| harbor | 9.9.9 | 3 | 3 | - | - | - | - |", out)

    def test_a_command_with_nothing_to_add_leaves_the_files_alone(self):
        self.draw()
        path = self.labels / "second-precision.tsv"
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        before = path.read_bytes()
        code, _, err = run(*self.common(), "uncertain")
        self.assertEqual(code, 0, err)
        self.assertEqual(path.read_bytes(), before)

    def test_the_scan_of_a_project_with_no_labels_is_not_read_for_calls(self):
        self.label()
        with open(self.projects, "a", encoding="utf-8", newline="\n") as file:
            file.write(f"quay\treserve\thttps://example.invalid/quay\t{'1' * 40}\t-\n")
        cbom = json.loads(json.dumps(CBOM))
        # A snippet that reads as a call, in a component of constants only.
        cbom["components"].append(component("MD5", "weak-now", ["java/name-constant"], [
            ("Q.java", 2, "Q.digest", "digest(\"MD5\");"),
        ], confidence="low"))
        (self.scans / "quay.sarif").write_text(json.dumps(SARIF), encoding="utf-8")
        (self.scans / "quay.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, out, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        self.assertIn("| `scans/quay.cdx.json`, without its serial number and timestamp |", out)

    def test_label_files_with_crlf_read_and_hash_as_with_lf(self):
        self.label()
        code, lf, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        for path in self.labels.iterdir():
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        code, crlf, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        self.assertEqual(lf, crlf)

    def test_two_builds_are_checked_each_against_its_own_scans(self):
        self.label()
        later = self.scan_folder("scans-later", "10.0.0", "cd" * 32)
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", later, "--clones", self.clones,
                           "--earlier", self.scans)
        self.assertEqual(code, 0, err)
        precision = self.rows("precision.tsv")
        for row in precision:
            if row["build"] == "10.0.0":
                row.update(label="wrong", reason="class", details="none")
        write_tsv(self.labels / "precision.tsv", score.PRECISION_COLUMNS,
                  [[row[c] for c in score.PRECISION_COLUMNS] for row in precision])
        second = self.rows("second-precision.tsv")
        for row in second:
            if row["build"] == "10.0.0":
                row.update(label="wrong", reason="class")
        write_tsv(self.labels / "second-precision.tsv", score.SECOND_PRECISION_COLUMNS,
                  [[row[c] for c in score.SECOND_PRECISION_COLUMNS] for row in second])

        def rows(build, seal, ledger7):
            return [
                ["harbor", build, SEAL, "5", "call", "Signature.getInstance", "SHA256withRSA", "yes", *seal, ""],
                ["harbor", build, LEDGER, "5", "call", "MessageDigest.getInstance", "SHA-1", "yes", "yes", "yes", "", ""],
                ["harbor", build, LEDGER, "7", "call", "MessageDigest.getInstance", "SHA-256", "yes", *ledger7, ""],
                ["harbor", build, VAULT, "4", "keystore", "KeyStore.getInstance", "PKCS12", "", "", "", "", ""],
            ]

        def score_with(later_seal, *folders):
            write_tsv(self.labels / "recall.tsv", score.RECALL_COLUMNS,
                      rows("9.9.9", ["yes", "yes", ""], ["yes", "no", "wrong-name"])
                      + rows("10.0.0", later_seal, ["yes", "yes", ""]))
            args = [arg for folder in folders for arg in ("--scans", folder)]
            return run(*self.common(), "score", *args)

        code, out, err = score_with(["yes", "no", "no-rule"], self.scans, later)
        self.assertEqual(code, 0, err)
        self.assertNotIn("warning", err)
        for line in ("| 9.9.9 | algorithm | 1 |", "| 10.0.0 | class | 4 |",
                     "| 9.9.9 | wrong-name | 1 |", "| 10.0.0 | no-rule | 1 |",
                     "| 9.9.9 | keystore | 1 |", "| 10.0.0 | keystore | 1 |",
                     "| The binary of `scans`, `shorline 9.9.9` |",
                     "| The binary of `scans-later`, `shorline 10.0.0` |",
                     f"| `scans-later/harbor.sarif` | `{sha(later / 'harbor.sarif', text=False)}` |"):
            self.assertIn(line, out)
        # Each table gives the builds as they were released, not by their text.
        for first, then in (("| 9.9.9 | algorithm | 1 |", "| 10.0.0 | class | 4 |"),
                            ("| 9.9.9 | wrong-name | 1 |", "| 10.0.0 | no-rule | 1 |")):
            self.assertLess(out.index(first), out.index(then), first)
        code, _, err = score_with(["no", "no", "bug"], self.scans, later)
        self.assertEqual(code, 1)
        self.assertIn(f"{SEAL}:5 is marked found=no, but the scan of 10.0.0 has there", err)
        code, _, err = score_with(["no", "no", "bug"], self.scans)
        self.assertEqual(code, 0, err)
        self.assertIn("no scan of harbor at 10.0.0 was given, so the found marks of 3 calls went unchecked", err)

    def test_the_findings_that_differ_are_counted_with_their_labels(self):
        self.label()
        later = self.scan_folder("scans-later", "10.0.0", "cd" * 32)
        cbom = json.loads((later / "harbor.cdx.json").read_text(encoding="utf-8"))
        del cbom["components"][3]["evidence"]["occurrences"][1]
        cbom["components"].append(component("SHA-384", "fine", ["java/jca/message-digest"], [
            (VAULT, 5, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);"),
            (VAULT, 6, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);"),
            (VAULT, 7, "MessageDigest.getInstance", "MessageDigest.getInstance(NAME);")]))
        (later / "harbor.cdx.json").write_text(json.dumps(cbom), encoding="utf-8")
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", later, "--clones", self.clones,
                           "--earlier", self.scans)
        self.assertEqual(code, 0, err)
        precision = self.rows("precision.tsv")
        new = [row for row in precision if row["build"] == "10.0.0" and row["path"] == VAULT]
        self.assertEqual(len(new), 3)
        new[0].update(label="wrong", reason="algorithm", details="none")
        new[1].update(label="correct", details="right")
        write_tsv(self.labels / "precision.tsv", score.PRECISION_COLUMNS,
                  [[row[c] for c in score.PRECISION_COLUMNS] for row in precision])
        table = ("## Findings that differ from an earlier build\n\n"
                 "New findings are those outside test code that the earlier scan lacks, with the alerts it marks "
                 "otherwise as a default. Each one is drawn for a label, in the group that took it. Lost findings are "
                 "the named ones of the earlier scan that the later one lacks, of any kind and in test code too; "
                 "a call that the later scan names otherwise is one lost and one new.\n\n"
                 "| Build | Earlier build | Projects | New | Marked otherwise | Labeled | Wrong | Lost |\n"
                 "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |\n"
                 "| 10.0.0 | 9.9.9 | 1 | 3 | 0 | 2 | 1 | 1 |\n\n## Recall")
        code, out, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn(table, out)
        self.assertIn(f"| `labels/changes.tsv` | `{sha(self.labels / 'changes.tsv')}` |", out)

        changes = self.rows("changes.tsv")
        columns = score.CHANGES_COLUMNS

        def problem(rows):
            write_tsv(self.labels / "changes.tsv", columns, [[row[c] for c in columns] for row in rows])
            code, _, err = run(*self.common(), "score")
            self.assertEqual(code, 1)
            return err

        self.assertEqual([row["change"] for row in changes], ["compared", "new", "new", "new", "lost"])
        self.assertIn("harbor at 10.0.0 is compared twice", problem(changes + changes[:1]))
        self.assertIn("has a row with no row before it that says the two builds were compared", problem(changes[1:]))
        self.assertIn("has a row with no row before it", problem([changes[0], dict(changes[4], earlier="8.8.8")]))
        self.assertIn(f"{changes[1]['id']} is there twice", problem(changes + changes[1:2]))
        self.assertIn("has change 'gone'", problem([changes[0], dict(changes[4], change="gone")]))
        old = next(row["id"] for row in precision if row["build"] == "9.9.9")
        for other in ("", "0123456789ab", old):
            err = problem([changes[0], dict(changes[1], id=other), *changes[2:]])
            self.assertIn(f"{other} is not in precision.tsv for that project and build", err)
        self.assertIn("has project 'nowhere'", problem([dict(changes[0], project="nowhere")]))

    def test_scans_given_twice_or_missing_are_refused(self):
        self.label()
        again = self.scan_folder("again", "9.9.9", "ab" * 32)
        for folders, message in (
            ((self.scans, self.scans), "two folders named scans"),
            ((self.scans, again), "a scan of harbor at 9.9.9 was given already"),
            ((self.root / "missing",), "is not a folder"),
        ):
            args = [arg for folder in folders for arg in ("--scans", folder)]
            code, _, err = run(*self.common(), "score", *args)
            self.assertEqual(code, 1, folders)
            self.assertIn(message, err)

    def test_a_file_whose_calls_disagree_with_recall_stops_the_score(self):
        self.label()
        path = self.labels / "files.tsv"
        rows = self.rows("files.tsv")
        for row in rows:
            if row["path"] == SEAL:
                row["calls"] = "2"
        write_tsv(path, score.FILES_COLUMNS, [[row[c] for c in score.FILES_COLUMNS] for row in rows])
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 1)
        self.assertIn(f"{SEAL}: files.tsv gives 2 calls, but recall.tsv lists 1 of kind call for 9.9.9", err)

    def test_the_tables_end_with_the_hash_of_every_input(self):
        self.label()
        code, out, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        receipt = out[out.index("## Inputs"):]
        self.assertIn(f"| `score.py` | `{sha(pathlib.Path(score.__file__))}` |", receipt)
        self.assertIn(f"| `projects.tsv` | `{sha(self.projects)}` |", receipt)
        for name in ("precision.tsv", "files.tsv", "recall.tsv", "second-precision.tsv", "second-files.tsv"):
            self.assertIn(f"| `labels/{name}` | `{sha(self.labels / name)}` |", receipt)
        self.assertIn(f"| The binary of `scans`, `shorline 9.9.9` | `{'ab' * 32}` |", receipt)
        self.assertIn(f"| `scans/harbor.sarif` | `{sha(self.scans / 'harbor.sarif', text=False)}` |", receipt)
        self.assertIn("| `scans/harbor.cdx.json`, without its serial number and timestamp |", receipt)
        (self.scans / "binary.sha256").unlink()
        code, out, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 0, err)
        self.assertNotIn("The binary of", out)
        self.assertIn("holds no binary.sha256", err)

    def test_a_group_with_no_calls_says_so_and_the_tables_end_with_one_line_break(self):
        self.label()
        code, out, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn("## weak-now calls outside test code that the draw did not pick\n\nNone.\n\n"
                      "## New findings outside test code that no other group took\n\nNew means ", out)
        self.assertIn("the table of findings that differ counts those draws, and `changes.tsv` names them.\n\nNone drawn.\n\n## Details", out)
        self.assertIn("## Findings that differ from an earlier build\n\nNone compared.\n\n## Recall", out)
        self.assertIn("## Precision of calls that alert, outside test code\n\n| Projects | Build |", out)
        self.assertTrue(out.endswith("|\n"), out[-40:])
        self.assertFalse(out.endswith("\n\n"))

    def test_a_file_that_holds_no_hash_stops_the_receipt(self):
        self.label()
        (self.scans / "binary.sha256").write_text("not a hash\n", encoding="utf-8")
        code, _, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 1)
        self.assertIn("holds no SHA-256", err)

    def test_a_count_that_is_no_number_stops_the_score(self):
        self.label()
        path = self.labels / "files.tsv"
        path.write_text(path.read_text(encoding="utf-8").replace("\t1\n", "\tone\n", 1), encoding="utf-8")
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 1)
        self.assertIn("has no count", err)

    def test_scans_of_another_build_say_that_nothing_was_checked(self):
        self.label()
        other = self.scan_folder("scans-other", "10.0.0", "cd" * 32)
        code, _, err = run(*self.common(), "score", "--scans", other)
        self.assertEqual(code, 0, err)
        self.assertIn("no scan of harbor at 9.9.9 was given, so the found marks of 3 calls went unchecked", err)

    def test_a_missing_projects_file_is_an_error(self):
        code, _, err = run("--projects", self.root / "missing.tsv", "--labels", self.labels, "score")
        self.assertEqual(code, 1)
        self.assertIn("missing.tsv is not a file", err)

    def test_an_uncertain_call_no_one_settles_is_wrong(self):
        self.label(second_label="uncertain")
        code, out, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn("| harbor | 9.9.9 | 2 | 1 | - | - |", out)
        self.assertIn("| 9.9.9 | unsettled | 1 |", out)

    def test_a_call_the_second_labeler_settles_as_wrong_keeps_that_reason(self):
        self.label(second_label="wrong")
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 1)
        self.assertIn("second-precision.tsv: ", err)
        self.assertIn("is wrong with no reason", err)
        second = self.rows("second-precision.tsv")
        for row in second:
            row["reason"] = "class"
        write_tsv(self.labels / "second-precision.tsv", score.SECOND_PRECISION_COLUMNS,
                  [[row[c] for c in score.SECOND_PRECISION_COLUMNS] for row in second])
        code, out, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn("| 9.9.9 | class | 1 |", out)
        self.assertIn("| 9.9.9 | algorithm | 1 |", out)

    def test_a_row_there_twice_stops_the_score(self):
        for name, message in (("precision.tsv", "precision.tsv: "), ("files.tsv", "files.tsv: harbor ")):
            self.label()
            path = self.labels / name
            path.write_bytes(path.read_bytes() + path.read_bytes().splitlines(keepends=True)[-1])
            code, _, err = run(*self.common(), "score")
            self.assertEqual(code, 1, name)
            self.assertIn(message, err)
            self.assertIn("is there twice", err)
            shutil.rmtree(self.labels)

    def test_the_second_labelers_calls_are_checked(self):
        self.label()
        [file] = self.rows("second-files.tsv")

        def score_with(calls, rows):
            write_tsv(self.labels / "second-files.tsv", score.SECOND_FILES_COLUMNS, [["harbor", file["path"], calls]])
            write_tsv(self.labels / "second-recall.tsv", score.SECOND_RECALL_COLUMNS, rows)
            return run(*self.common(), "score")

        def row(path, kind, line="5"):
            return ["harbor", path, line, kind, "X.getInstance", "X"]

        for calls, rows, code, message in (
            ("1", [row(file["path"], "Call")], 1, "has kind 'Call'"),
            ("1", [row(file["path"], "call", line="five")], 1, "has no line"),
            ("0", [row("Nope.java", "call")], 1, "Nope.java is not in second-files.tsv"),
            ("7", [row(file["path"], "call")], 1, "second-files.tsv gives 7 calls, but second-recall.tsv lists 1 of kind call"),
            ("", [row(file["path"], "call")], 0, "is left out of the agreement"),
            ("1", [row(file["path"], "call"), row(file["path"], "keystore")], 0, ""),
        ):
            got, _, err = score_with(calls, rows)
            self.assertEqual(got, code, (calls, rows, err))
            self.assertIn(message, err)
            if calls == "":
                # Already named as left out; not counted again as unread.
                self.assertNotIn("for the second labeler not read yet", err)

    def test_a_second_labelers_row_that_matches_nothing_stops_the_score(self):
        for name, old, new, message in (
            ("second-precision.tsv", None, "1.23457E+11", "second-precision.tsv: 1.23457E+11 is not in precision.tsv"),
            ("second-files.tsv", "harbor\tsrc/", "harbor\tSrc/", "is not in files.tsv"),
        ):
            self.label()
            path = self.labels / name
            old = old or self.rows(name)[0]["id"]
            path.write_bytes(path.read_bytes().replace(old.encode(), new.encode(), 1))
            path = self.labels / "second-recall.tsv"
            path.write_bytes(path.read_bytes().replace(b"harbor\tsrc/", b"harbor\tSrc/"))
            code, _, err = run(*self.common(), "score")
            self.assertEqual(code, 1, name)
            self.assertIn(message, err)
            shutil.rmtree(self.labels)

    def test_a_labeled_call_with_no_details_gives_a_warning(self):
        self.label()
        precision = self.rows("precision.tsv")
        for row in precision:
            if row["label"] != "correct":
                row["details"] = ""
        precision[0]["details"] = "" if precision[0]["label"] == "correct" else precision[0]["details"]
        bare = sum(1 for row in precision if row["label"] in ("correct", "wrong") and not row["details"])
        self.assertGreaterEqual(bare, 1)
        self.assertLess(bare, sum(1 for row in precision if not row["details"]))
        write_tsv(self.labels / "precision.tsv", score.PRECISION_COLUMNS,
                  [[row[c] for c in score.PRECISION_COLUMNS] for row in precision])
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn(f"warning: {score.plural(bare, 'call')} labeled with no details", err)

    def test_a_build_drawn_with_no_recall_rows_gives_a_warning(self):
        self.label()
        later = self.scan_folder("scans-later", "10.0.0", "cd" * 32)
        code, _, err = run(*self.common(), "draw", "harbor", "--scans", later, "--clones", self.clones,
                           "--earlier", self.scans)
        self.assertEqual(code, 0, err)
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn("harbor is scanned with 10.0.0 and its files hold calls, but recall.tsv has no rows", err)
        self.assertNotIn("harbor is scanned with 9.9.9", err)
        # A build that reports no call for the project is known from its scans.
        silent = self.scan_folder("scans-silent", "7.7.7", "ef" * 32)
        for file, document in (("harbor.sarif", {"runs": [dict(SARIF["runs"][0], results=[])]}),
                               ("harbor.cdx.json", dict(CBOM, components=[]))):
            (silent / file).write_text(json.dumps(document).replace("9.9.9", "7.7.7"), encoding="utf-8")
        code, _, err = run(*self.common(), "score")
        self.assertNotIn("7.7.7", err)
        code, _, err = run(*self.common(), "score", "--scans", silent)
        self.assertEqual(code, 0, err)
        self.assertIn("harbor is scanned with 7.7.7 and its files hold calls", err)
        # A project whose files hold no calls has nothing to list.
        files = self.rows("files.tsv")
        write_tsv(self.labels / "files.tsv", score.FILES_COLUMNS,
                  [[row["project"], row["group"], row["candidates"], row["path"], "0"] for row in files])
        write_tsv(self.labels / "recall.tsv", score.RECALL_COLUMNS, [])
        write_tsv(self.labels / "second-recall.tsv", score.SECOND_RECALL_COLUMNS, [])
        second = self.rows("second-files.tsv")
        write_tsv(self.labels / "second-files.tsv", score.SECOND_FILES_COLUMNS, [[row["project"], row["path"], "0"] for row in second])
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertNotIn("recall.tsv has no rows", err)

    def test_unfinished_work_of_the_second_labeler_gives_a_warning(self):
        self.label()
        second = self.rows("second-precision.tsv")
        for row in second:
            row["label"] = ""
        write_tsv(self.labels / "second-precision.tsv", score.SECOND_PRECISION_COLUMNS,
                  [[row[c] for c in score.SECOND_PRECISION_COLUMNS] for row in second])
        files = self.rows("second-files.tsv")
        write_tsv(self.labels / "second-files.tsv", score.SECOND_FILES_COLUMNS,
                  [[row["project"], row["path"], ""] for row in files])
        write_tsv(self.labels / "second-recall.tsv", score.SECOND_RECALL_COLUMNS, [])
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 0, err)
        self.assertIn(f"warning: {score.plural(len(second), 'call')} for the second labeler not labeled yet", err)
        self.assertIn(f"warning: {score.plural(len(files), 'file')} for the second labeler not read yet", err)

    def test_a_call_named_but_not_found_stops_the_score(self):
        self.label()
        path = self.labels / "recall.tsv"
        text = path.read_text(encoding="utf-8").replace(
            "SHA-1\tyes\tyes\tyes", "SHA-1\tyes\tno\tyes")
        path.write_text(text, encoding="utf-8")
        code, _, err = run(*self.common(), "score")
        self.assertEqual(code, 1)
        self.assertIn("is named but not found", err)

    def test_a_call_marked_not_found_that_the_scan_has_stops_the_score(self):
        self.label(mark_found_wrongly=True)
        code, _, err = run(*self.common(), "score", "--scans", self.scans)
        self.assertEqual(code, 1)
        self.assertIn(f"{SEAL}:5 is marked found=no, but the scan of 9.9.9 has there", err)


class ResultsTest(unittest.TestCase):
    def test_results_md_gives_the_hashes_of_the_files_beside_it(self):
        """results.md is score.py's output for this folder. A later change to
        the script, the projects or a label file must come with a new one."""
        here = pathlib.Path(score.__file__).resolve().parent
        results = (here / "results.md").read_text(encoding="utf-8")
        given = dict(re.findall(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|$", results[results.index("## Inputs"):], re.M))
        files = [here / "score.py", here / "projects.tsv", *score.label_paths(here / "labels").values()]
        for path in files:
            title = path.name if path.parent == here else f"labels/{path.name}"
            self.assertEqual(given.get(title), sha(path), f"results.md is not the output for {title}: make it again")


class UnseenTest(unittest.TestCase):
    def test_the_unseen_projects_are_the_first_seven_of_the_list_that_pass(self):
        """unseen.tsv and projects.tsv follow the rule in README.md: the
        repositories not left out are taken in the order of their hash,
        until seven have 15 lines or more: four for 0.3.0, then three for
        0.4.0."""
        here = pathlib.Path(score.__file__).resolve().parent
        columns = ("rank", "repository", "stars", "left_out", "commit", "lines")
        rows = score.read_tsv(here / "unseen.tsv", columns)
        self.assertEqual([row["rank"] for row in rows], [str(rank) for rank in range(1, len(rows) + 1)])
        self.assertEqual(len(rows) % 100, 0)
        kept = {row["repository"]: row for row in rows if row["left_out"] == "-"}
        order = [kept[name] for name in score.draw_order("unseen", kept)]
        taken = [row for row in order if row["lines"] != "-"]
        self.assertEqual(taken, order[:len(taken)])
        self.assertEqual({row["lines"] for row in rows if row["left_out"] != "-"}, {"-"})
        passed = [row for row in taken if int(row["lines"]) >= 15]
        self.assertEqual(len(passed), 7)
        self.assertEqual(taken[-1], passed[-1])
        projects = score.read_projects(here / "projects.tsv").values()
        pinned = [(project["role"], project["url"], project["commit"])
                  for project in projects if project["role"] in score.UNSEEN_ROLES]
        roles = ["unseen"] * 3 + ["unseen-reserve"] + ["unseen-0.4.0"] * 3
        self.assertEqual(pinned, [(role, f"https://github.com/{row['repository']}", row["commit"])
                                  for role, row in zip(roles, passed)])


class MathTest(unittest.TestCase):
    def test_patterns(self):
        cases = [
            ("a/src/test/java/X.java", "**/src/test*/", True),
            ("src/testFixtures/java/X.java", "**/src/test*/", True),
            ("a/src/main/java/X.java", "**/src/test*/", False),
            ("tests/X.java", "tests/", True),
            ("a/tests/X.java", "tests/", False),
            ("a/tests/X.java", "**/tests/", True),
            ("testsuite-http2/src/main/X.java", "testsuite*/", True),
            ("tests", "tests/", False),
            ("Tests/X.java", "tests/", False),
        ]
        for path, pattern, expected in cases:
            self.assertEqual(score.matches(path, pattern), expected, (path, pattern))

    def test_builds_are_in_the_order_of_their_release(self):
        builds = ["0.1.0-rc.2", "0.1.0-rc.10", "0.1.0", "0.2.0-rc.1", "0.2.0", "0.10.0-rc.1", "1.0.0"]
        self.assertEqual(sorted(reversed(builds), key=score.release), builds)
        for build in ("0.2", "0.2.0-beta.1", "v0.2.0", "0.2.0+dirty", ""):
            with self.assertRaises(score.Problem):
                score.release(build)
        # In the tables, a build that is no version goes last.
        mixed = ["main", "0.2.0", "0.10.0-rc.1", "0.2.0-rc.1", "0.1.0-rc.10", "dev", "0.1.0-rc.2"]
        self.assertEqual(score.in_release_order(mixed),
                         ["0.1.0-rc.2", "0.1.0-rc.10", "0.2.0-rc.1", "0.2.0", "0.10.0-rc.1", "dev", "main"])

    def test_wilson(self):
        low, high = score.wilson(9, 10)
        self.assertAlmostEqual(low, 0.5958, places=4)
        self.assertAlmostEqual(high, 0.9821, places=4)
        self.assertEqual(score.wilson(10, 10)[1], 1.0)
        self.assertIsNone(score.wilson(0, 0))

    def test_a_file_stands_for_the_unread_files_of_its_group(self):
        strata = {
            ("p", "likely"): [(5.0, 2, 2, 2), (5.0, 1, 0, 0)],
            ("p", "other"): [(100.0, 1, 0, 0)],
        }
        self.assertAlmostEqual(score.weighted(strata, 2), 10 / 115)
        first = score.bootstrap(strata, 2, "x")
        self.assertEqual(first, score.bootstrap(strata, 2, "x"))
        self.assertLessEqual(0.0, first[0])
        self.assertLessEqual(first[0], first[1])
        self.assertLessEqual(first[1], 1.0)

    def test_a_file_weighs_its_group_size_over_the_files_read(self):
        files = [
            {"project": "p", "group": "likely", "candidates": "10", "path": "A.java", "calls": "2"},
            {"project": "p", "group": "likely", "candidates": "10", "path": "B.java", "calls": "1"},
            {"project": "p", "group": "other", "candidates": "100", "path": "C.java", "calls": "1"},
            # Read only for another build, so it stays out of build 1.
            {"project": "q", "group": "likely", "candidates": "7", "path": "D.java", "calls": "1"},
        ]

        def call(path, line, found, covered="yes"):
            return {"project": "p", "build": "1", "path": path, "line": line, "kind": "call",
                    "covered": covered, "found": found, "named": found}

        recall = [call("A.java", "1", "yes"), call("A.java", "2", "yes"), call("B.java", "1", "no"),
                  call("C.java", "1", "no", covered="no"),
                  {"project": "p", "build": "1", "path": "C.java", "line": "9", "kind": "keystore",
                   "covered": "", "found": "", "named": ""},
                  dict(call("D.java", "1", "no"), project="q", build="2")]
        strata = score.recall_strata(files, recall, "1", ["p", "q"], covered_only=False)
        self.assertEqual(sorted(strata), [("p", "likely"), ("p", "other")])
        self.assertAlmostEqual(score.weighted(strata, 2), 10 / 115)
        covered = score.recall_strata(files, recall, "1", ["p"], covered_only=True)
        self.assertAlmostEqual(score.weighted(covered, 2), 10 / 15)

    def test_a_project_scanned_with_no_calls_still_counts_its_files(self):
        files = [
            {"project": "p", "group": "likely", "candidates": "3", "path": "A.java", "calls": "0"},
            {"project": "p", "group": "other", "candidates": "9", "path": "B.java", "calls": "0"},
            {"project": "q", "group": "likely", "candidates": "3", "path": "C.java", "calls": "1"},
        ]
        strata = score.recall_strata(files, [], "1", ["p", "q"], covered_only=False, scanned={("p", "1"), ("q", "1")})
        self.assertEqual(sorted(strata), [("p", "likely"), ("p", "other")])
        none = score.recall_strata(files, [], "2", ["p", "q"], covered_only=False, scanned={("p", "1")})
        self.assertEqual(dict(none), {})

    def test_the_draw_is_by_the_hash_the_readme_gives(self):
        keys = ["a", "b", "c", "d", "e"]
        expected = sorted(keys, key=lambda key: hashlib.sha256(f"{score.SEED}|x|{key}".encode()).hexdigest())
        self.assertEqual(score.draw_order("x", keys), expected)

    def test_disagreement_over_a_twentieth_asks_for_a_relabel(self):
        mine = [{"id": str(i), "project": "p", "build": "1", "label": "correct"} for i in range(400)]
        blind = sorted(score.blind_ids(mine))
        self.assertEqual(len(blind), 40)
        theirs = [{"id": id_, "label": "wrong" if n < 2 else "correct"} for n, id_ in enumerate(blind)]
        warnings, out = [], []
        score.agreement_tables(mine, theirs, [], [], [], out, warnings)
        self.assertIn("| Calls labeled correct | 1 | 40 | 38 | 95.0% |", out)
        self.assertEqual(warnings, [])
        theirs[2]["label"] = "wrong"
        score.agreement_tables(mine, theirs, [], [], [], out, warnings)
        self.assertEqual(len(warnings), 1)
        self.assertIn("calls labeled correct", warnings[0])

    def test_the_blind_tenth_is_drawn_for_each_project_and_build(self):
        rows = [{"id": f"{p}{b}{i}", "project": p, "build": b} for p in "pq" for b in "12" for i in range(5)]
        blind = score.blind_ids(rows)
        self.assertEqual(sorted(id_[:2] for id_ in blind), ["p1", "p2", "q1", "q2"])

    def test_the_agreement_leaves_out_calls_outside_the_blind_tenth(self):
        mine = [{"id": str(i), "project": "p", "build": "1", "label": "wrong"} for i in range(20)]
        blind = score.blind_ids(mine)
        self.assertEqual(len(blind), 2)
        # A settled `uncertain` call, its first label since copied from the second.
        [outside] = [row["id"] for row in mine if row["id"] not in blind][:1]
        theirs = [{"id": id_, "label": "correct"} for id_ in sorted(blind)] + [{"id": outside, "label": "wrong"}]
        out = []
        score.agreement_tables(mine, theirs, [], [], [], out, [])
        self.assertIn("| Calls labeled wrong | 1 | 2 | 0 | 0.0% |", out)

    def test_the_agreement_has_a_row_for_each_build(self):
        mine = [
            {"id": f"{build}-{i}", "project": "p", "build": build, "label": "correct"}
            for build, calls in (("2", 300), ("1", 20)) for i in range(calls)
        ]
        theirs = [{"id": id_, "label": "correct"} for id_ in sorted(score.blind_ids(mine))]
        theirs[0]["label"] = "wrong"
        warnings, out = [], []
        score.agreement_tables(mine, theirs, [], [], [], out, warnings)
        rows = [line for line in out if line.startswith("| Calls labeled")]
        self.assertEqual(rows, [
            "| Calls labeled correct | 1 | 2 | 1 | 50.0% |",
            "| Calls labeled correct | 2 | 30 | 30 | 100.0% |",
        ])
        # One of 2 is over the 5%, though one of 32 over both builds is not.
        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("1: "), warnings[0])

    def test_two_calls_on_one_line_stay_two_in_the_agreement(self):
        def call(line, build="1"):
            return {"project": "p", "build": build, "path": "A.java", "line": line, "kind": "call"}

        mine = [call("12"), call("12"), call("20"), call("12", build="2")]
        theirs = [call("12"), call("20"), dict(call("30"), kind="keystore")]
        out = []
        score.agreement_tables([], [], mine, [{"project": "p", "path": "A.java", "calls": "2"}], theirs, out, [])
        self.assertIn("| Calls listed in 1 file | each project's first | 3 | 2 | 66.7% |", out)

    def test_the_likely_search_takes_a_spec_built_with_its_package(self):
        for text, likely in (
            ('new ECGenParameterSpec("secp256r1")', True),
            ('new java.security.spec.ECGenParameterSpec ("secp256r1")', True),
            ('new java.security.spec.NamedParameterSpec("X25519")', True),
            ('new java.security.spec.PKCS8EncodedKeySpec(bytes)', False),
            ("// see ECGenParameterSpec(", False),
        ):
            self.assertEqual(bool(score.LIKELY.search(text)), likely, text)

    def test_a_sarif_path_is_decoded_to_meet_the_cbom(self):
        sarif = {"runs": [{"results": [result("weak-now/md5", "a%20b/X.java", 3, "java/jca/message-digest", "MD5")]}]}
        cbom = {"components": [component("MD5", "weak-now", ["java/jca/message-digest"], [
            ("a b/X.java", 3, "MessageDigest.getInstance", 'MessageDigest.getInstance("MD5")'),
        ])]}
        [call] = score.alerts(sarif, cbom)
        self.assertEqual((call["path"], call["symbol"]), ("a b/X.java", "MessageDigest.getInstance"))

    def test_a_cbom_hash_leaves_out_what_changes_on_every_scan(self):
        path = pathlib.Path(tempfile.mkdtemp()) / "a.cdx.json"
        try:
            def digest_of(cbom):
                path.write_text(json.dumps(cbom), encoding="utf-8")
                return score.cbom_digest(path)

            first = dict(json.loads(json.dumps(CBOM)), serialNumber="urn:uuid:1")
            first["metadata"]["timestamp"] = "2026-12-11T00:00:00Z"
            again = dict(json.loads(json.dumps(first)), serialNumber="urn:uuid:2")
            again["metadata"]["timestamp"] = "2026-12-12T00:00:00Z"
            self.assertEqual(digest_of(first), digest_of(again))
            again["components"][1]["name"] = "SHA512withRSA"
            self.assertNotEqual(digest_of(first), digest_of(again))
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)

    def test_a_count_of_one_takes_the_singular(self):
        self.assertEqual(score.plural(1, "call"), "1 call")
        self.assertEqual(score.plural(0, "file"), "0 files")

    def test_is_call(self):
        self.assertTrue(score.is_call({"symbol": "Cipher.getInstance", "additionalContext": "Cipher.getInstance (\"AES\")"}))
        self.assertTrue(score.is_call({"symbol": "new SHA256Digest", "additionalContext": "new SHA256Digest()"}))
        self.assertTrue(score.is_call({"symbol": "new SHA256Digest",
                                       "additionalContext": "new org.bouncycastle.crypto.digests.SHA256Digest()"}))
        self.assertFalse(score.is_call({"symbol": "new SHA256Digest", "additionalContext": "new SHA256Digest"}))
        self.assertFalse(score.is_call({"symbol": "Algo.AES", "additionalContext": "String AES = \"AES\";"}))
        with self.assertRaises(score.Problem):
            score.is_call({"symbol": "", "additionalContext": "x", "location": "a", "line": 1})


if __name__ == "__main__":
    unittest.main()
