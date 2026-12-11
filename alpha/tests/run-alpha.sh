#!/bin/sh
# Runs the Alpha Scouting attacker tests against a local copy of the server code.
# Usage: sh tests/run-alpha.sh   (needs Node 22+)
cd "$(dirname "$0")"
sed -e 's#"@netlify/blobs"#"./fake-blobs.mjs"#' ../netlify/functions/notes.mjs > .alpha-under-test.mjs
node alpha-attack.mjs; status=$?
rm -f .alpha-under-test.mjs
exit $status
