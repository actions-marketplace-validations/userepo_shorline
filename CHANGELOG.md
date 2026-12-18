# Changes

<!-- One section per version, newest first, under a heading of the form
"## 0.1.2". The release workflow copies the section of the version it
releases into the release notes, and CI fails when the workspace's stable
version has none. A release candidate, such as 0.2.0-rc.1, uses the section
of the version it leads to unless it has one of its own. Write each
paragraph and list item on one line: a release page breaks lines where the
text does. A section ends at the next "## " heading outside a code block
fenced with ``` or ~~~, so show examples in such a block, not in <pre>. A
comment like this one, opened at the start of a line, is not copied, and a
section with nothing else counts as missing. In the section of the version
checked, text after a comment, on the line that closes it, fails: put it
on a line of its own. -->

## 0.1.1

Shorline now gives what NIST says about ending the use of quantum-vulnerable algorithms: the final NIST IR 8547, published in October 2026, and FIPS 186-5 for DSA. It reports the same findings as 0.1.0.

- **Transition dates:** the SARIF help followed the 2024 draft of IR 8547, which deprecated only the algorithms with 112 bits of security after 2030. It now follows the final report, which deprecates all the quantum-vulnerable algorithms NIST approves after 2030 and disallows them after 2035.
- **DSA:** the help and the CBOM now say that NIST no longer approves DSA for new signatures. Since 2023, FIPS 186-5 keeps it only to verify existing ones.
- **ElGamal, DHIES, ECIES, ECNR and SM2:** they had dates NIST never gave them. IR 8547 lists every quantum-vulnerable algorithm NIST approves, and these are not among them, so the help and the CBOM now say so.
- **Short keys:** the advice now says that for DSA, DHIES and ElGamal a longer key is not enough, since NIST does not approve them for new use.
- **Library:** `shorline-core` adds `Concern::nist_transition` and deprecates `Verdict::deadline`.

## 0.1.0

First release.
