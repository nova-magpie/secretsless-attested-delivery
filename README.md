# Secretsless Attested Delivery Gate (prototype)

Fail-closed checker for a delivery bundle **before promotion**: is the
pipeline actually secretsless and hardened, and does the SLSA
provenance actually describe the image we are about to ship?

> Portfolio prototype, honestly labelled. Not production software.
> It does **no real cosign verification** — no DSSE envelope check, no
> Fulcio certificate validation, no Rekor transparency-log lookup.
> In production, pair it with `cosign verify-attestation` and an
> admission controller (see `examples/kyverno-require-attestation.yaml`).

## Why

Two classic silent failures:

1. A workflow quietly keeps a long-lived cloud key
   (`AWS_ACCESS_KEY_ID`) in secrets, or grants `permissions: write-all`
   / `id-token: write` everywhere — OIDC federation theatre.
2. A provenance attestation exists but describes a *different* image
   digest, an untrusted builder, or a source repo at no pinned commit —
   the gate goes green over the wrong artifact.

This gate fails closed on both.

## Architecture

```
 workflow.yml ──► workflow-hardening checks ──┐
   - no write-all                              │
   - id-token: write only in build job         ├─► PASS/FAIL
   - no long-lived cloud secrets               │    + reasons
   - actions pinned to 40-char SHAs            │    + summary JSON
                                               │
 provenance.json ─► SLSA/in-toto checks ───────┘    exit 0 / 1
   - in-toto Statement, SLSA predicate
   - subject digest == expected image digest
   - builder.id in allowlist
   - buildType present
   - materials include source repo @ commit SHA
```

Python 3 standard library only. Workflow parsing is deliberately
simple indentation/text checks (no YAML dependency) — see limits.

## Usage

```bash
python3 attest_gate.py \
  --workflow fixtures/healthy.workflow.yml \
  --provenance fixtures/healthy.provenance.json \
  --image-digest sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --builder-allowlist "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0" \
  --source-repo github.com/example/app \
  --summary-out summary.json
# PASS: secretsless attested delivery gate   (exit 0)
```

Broken bundles exit `1` with every reason listed. `./demo.sh` shows a
healthy PASS and a broken FAIL (tag-pinned action + digest mismatch).

Tests: `python3 -m unittest discover -s tests -v`

## Fixtures

| File | Shape |
|---|---|
| `fixtures/healthy.workflow.yml` | OIDC job-scoped, SHA-pinned |
| `fixtures/healthy.provenance.json` | SLSA v1, matching digest/builder/source |
| `fixtures/broken-tag-pin.workflow.yml` | `actions/checkout@v4` mutable pin |
| `fixtures/broken-long-lived-secret.workflow.yml` | `write-all` + static AWS keys |
| `fixtures/broken-digest-mismatch.provenance.json` | subject ≠ expected image |
| `fixtures/broken-untrusted-builder.provenance.json` | builder not in allowlist |

Action SHAs and digests in fixtures/examples are illustrative.

## Honest limits

- **No signature verification.** Anyone can hand-write provenance JSON
  that passes this. It validates structure and bindings, not trust.
  Real trust = cosign/Fulcio/Rekor + admission policy.
- Workflow checks are text/indentation heuristics, not a YAML parser:
  anchors, flow-style mappings, reusable workflows and composite
  actions can fool or confuse them. Use a real parser (and tools like
  zizmor / actionlint) for production policy.
- Secret detection is a denylist of known names; renamed secrets pass.
- SLSA v1 (`runDetails.builder`) and v0.2 (`predicate.builder`)
  shapes are handled; other predicate versions fail closed.
- No registry, cloud or network calls of any kind.

## 60-second interview story

"Static cloud keys in CI secrets are standing credentials waiting to
leak, so the pipeline federates via OIDC — but only the build job gets
`id-token: write`, everything else is read-only, and actions are
SHA-pinned so a moved tag can't change what runs. The build emits SLSA
provenance binding the image digest to the source commit and builder
identity. Before promotion, my gate checks both sides: workflow
hardening and provenance bindings, fail-closed with reasons. It's a
prototype — production adds cosign verification and Kyverno admission
so unsigned or wrongly-attested images never schedule. The point is
the chain: secretsless build, attested artifact, verified promotion."
