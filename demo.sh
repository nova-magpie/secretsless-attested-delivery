#!/usr/bin/env bash
# Demo: healthy bundle PASSes, broken bundle FAILs closed.
set -u
cd "$(dirname "$0")"
BUILDER="https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0"
DIGEST="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
echo "=== Healthy bundle (expect PASS) ==="
python3 attest_gate.py \
  --workflow fixtures/healthy.workflow.yml \
  --provenance fixtures/healthy.provenance.json \
  --image-digest "$DIGEST" \
  --builder-allowlist "$BUILDER" \
  --source-repo github.com/example/app \
  --summary-out /tmp/attest-summary.json
healthy=$?
cat /tmp/attest-summary.json
echo
echo "=== Broken bundle: tag pin + digest mismatch (expect FAIL) ==="
python3 attest_gate.py \
  --workflow fixtures/broken-tag-pin.workflow.yml \
  --provenance fixtures/broken-digest-mismatch.provenance.json \
  --image-digest "$DIGEST" \
  --builder-allowlist "$BUILDER" \
  --source-repo github.com/example/app
broken=$?
echo
if [ "$healthy" -eq 0 ] && [ "$broken" -eq 1 ]; then
  echo "Demo OK: healthy PASS, broken FAIL (fail-closed)."
  exit 0
fi
echo "Demo FAILED: healthy exit=$healthy broken exit=$broken"
exit 1
