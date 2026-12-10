#!/usr/bin/env bash
# Checks what the Action wrote for crates/shorline/tests/action, scanned
# with `exclude: /src/test/`.
#
# usage: check-action.sh <outcome> <exit code> <cbom> <sarif> <expected exit code>
# where outcome is the Action step's, success or failure.
set -euo pipefail

outcome=$1
code=$2
cbom=$3
sarif=$4
expected=$5

problems=0
problem() {
    echo "::error::$1"
    problems=$((problems + 1))
}

# jq on Windows ends its lines with CR.
query() {
    jq -r "$1" "$2" | tr -d '\r'
}

if [ "$code" != "$expected" ]; then
    problem "exit code $code, expected $expected"
fi
want=success
if [ "$expected" != 0 ]; then
    want=failure
fi
if [ "$outcome" != "$want" ]; then
    problem "the step's outcome is $outcome, expected $want"
fi

rules=$(query '[.runs[0].results[].ruleId] | sort | join(" ")' "$sarif")
if [ "$rules" != "quantum-vulnerable/rsa weak-now/md5" ]; then
    problem "SARIF rules: $rules"
fi
# From the root of the repository, which GitHub reads them from; the
# excluded test file is not there.
uris=$(query '[.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri] | unique | join(" ")' "$sarif")
if [ "$uris" != "crates/shorline/tests/action/src/main/java/org/harborline/ledger/Sums.java" ]; then
    problem "SARIF paths: $uris"
fi

names=$(query '[.components[] | select(.type == "cryptographic-asset") | .name] | sort | join(" ")' "$cbom")
if [ "$names" != "MD5 RSA-3072" ]; then
    problem "CBOM algorithms: $names"
fi

if [ "$problems" != 0 ]; then
    exit 1
fi
echo "The Action's outputs are as expected."
