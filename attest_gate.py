#!/usr/bin/env python3
"""Secretsless attested delivery gate (prototype).

Validates a delivery bundle before promotion:
  1. GitHub Actions workflow hardening (text checks, stdlib only)
  2. SLSA / in-toto provenance structure and bindings

Fail-closed: anything missing, malformed or unrecognised is a FAIL,
never a silent pass. This is NOT a signature verifier -- it does not
run cosign, check Fulcio/Rekor, or validate DSSE envelopes. Pair it
with real verification (cosign verify-attestation) in production.
"""
import argparse
import json
import re
import sys

LONG_LIVED_SECRET_PATTERNS = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AZURE_CLIENT_SECRET",
    "GCP_SA_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
]

SHA40 = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
ID_TOKEN_RE = re.compile(r"^(\s*)id-token:\s*write\s*$")
PERMISSIONS_WRITE_ALL_RE = re.compile(r"^\s*permissions:\s*write-all\s*$")


def check_workflow(text, build_job="build"):
    """Return list of failure reasons for a workflow file's text."""
    reasons = []
    if not text or not text.strip():
        return ["workflow file is empty"]
    for pattern in LONG_LIVED_SECRET_PATTERNS:
        if pattern in text:
            reasons.append(
                f"long-lived cloud secret referenced: {pattern} "
                "(use OIDC federation instead)")
    in_jobs = False
    current_job = None
    build_job_has_id_token = False
    for line in text.splitlines():
        if PERMISSIONS_WRITE_ALL_RE.match(line):
            reasons.append("permissions: write-all is not allowed")
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and stripped:
            in_jobs = stripped.startswith("jobs:")
            current_job = None
            continue
        if in_jobs and indent == 2 and stripped.endswith(":") \
                and not stripped.startswith("-"):
            current_job = stripped[:-1].strip("'\"")
        if ID_TOKEN_RE.match(line):
            if current_job == build_job and indent >= 6:
                build_job_has_id_token = True
            else:
                reasons.append(
                    "id-token: write outside the build job's job-level "
                    f"permissions (job={current_job!r}, indent={indent})")
        um = USES_RE.match(line)
        if um:
            ref = um.group(1)
            if ref.startswith("./") or ref.startswith("../"):
                continue
            if "@" not in ref:
                reasons.append(f"action not pinned at all: {ref}")
                continue
            pin = ref.rsplit("@", 1)[1]
            if not SHA40.match(pin):
                reasons.append(
                    "action pinned to a mutable ref, not a full "
                    f"40-char commit SHA: {ref}")
    if not build_job_has_id_token:
        reasons.append(
            f"build job {build_job!r} has no job-level "
            "id-token: write (OIDC federation not configured)")
    return reasons


def _materials(predicate):
    build_def = predicate.get("buildDefinition") or {}
    mats = build_def.get("resolvedDependencies")
    if isinstance(mats, list):
        return mats
    mats = predicate.get("materials")
    return mats if isinstance(mats, list) else []


def _build_type(predicate):
    build_def = predicate.get("buildDefinition") or {}
    return build_def.get("buildType") or predicate.get("buildType")


def check_provenance(data, expected_digest, builder_allowlist,
                     source_repo=None):
    """Return list of failure reasons for parsed provenance JSON."""
    reasons = []
    if not isinstance(data, dict):
        return ["provenance is not a JSON object"]
    if "in-toto" not in str(data.get("_type", "")):
        reasons.append(
            f"not an in-toto Statement (_type={data.get('_type')!r})")
    pred_type = str(data.get("predicateType", ""))
    if "slsa" not in pred_type.lower() \
            or "provenance" not in pred_type.lower():
        reasons.append(
            f"predicateType is not SLSA provenance ({pred_type!r})")
    expected = (expected_digest or "").removeprefix("sha256:").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        reasons.append("expected image digest is missing or malformed")
        expected = None
    subjects = data.get("subject")
    if not isinstance(subjects, list) or not subjects:
        reasons.append("provenance has no subject")
    elif expected:
        digests = []
        for s in subjects:
            if isinstance(s, dict) and isinstance(s.get("digest"), dict):
                d = s["digest"].get("sha256")
                if isinstance(d, str):
                    digests.append(d.lower())
        if expected not in digests:
            reasons.append(
                "subject digest does not match expected image digest "
                f"(subjects={digests or 'none'}, expected={expected})")
    predicate = data.get("predicate")
    if not isinstance(predicate, dict):
        reasons.append("provenance predicate missing or malformed")
        return reasons
    if not _build_type(predicate):
        reasons.append("provenance buildType missing")
    # SLSA v1: runDetails.builder.id; v0.2: predicate.builder.id
    run_details = predicate.get("runDetails") or {}
    builder = predicate.get("builder") or (
        run_details.get("builder") if isinstance(run_details, dict)
        else None) or {}
    builder_id = builder.get("id") if isinstance(builder, dict) else None
    if not builder_id:
        reasons.append("provenance builder.id missing")
    elif builder_allowlist and builder_id not in builder_allowlist:
        reasons.append(f"untrusted builder.id: {builder_id}")
    mats = _materials(predicate)
    if not mats:
        reasons.append("provenance materials/resolvedDependencies empty")
    else:
        def has_commit(m):
            if not isinstance(m, dict):
                return False
            digest = m.get("digest") or {}
            if isinstance(digest, dict):
                for v in digest.values():
                    if isinstance(v, str) and SHA40.match(v.lower()):
                        return True
            return bool(re.search(r"[@#][0-9a-f]{40}\b",
                                  str(m.get("uri", ""))))
        if source_repo:
            ok = any(isinstance(m, dict)
                     and source_repo in str(m.get("uri", ""))
                     and has_commit(m) for m in mats)
            if not ok:
                reasons.append(
                    f"materials do not include source repo {source_repo} "
                    "pinned at a commit SHA")
        elif not any(has_commit(m) for m in mats):
            reasons.append("no material pinned at a commit SHA")
    return reasons


def evaluate(workflow_text, provenance_data, expected_digest,
             builder_allowlist, source_repo=None, build_job="build"):
    wf = check_workflow(workflow_text, build_job=build_job)
    prov = check_provenance(provenance_data, expected_digest,
                            builder_allowlist, source_repo)
    checks = [
        {"name": "workflow-hardening",
         "status": "fail" if wf else "pass", "reasons": wf},
        {"name": "slsa-provenance",
         "status": "fail" if prov else "pass", "reasons": prov},
    ]
    failed = [c for c in checks if c["status"] == "fail"]
    return {"decision": "FAIL" if failed else "PASS", "checks": checks,
            "reasons": [r for c in failed for r in c["reasons"]]}


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Fail-closed secretsless attested delivery gate")
    p.add_argument("--workflow", required=True)
    p.add_argument("--provenance", required=True)
    p.add_argument("--image-digest", required=True)
    p.add_argument("--builder-allowlist", action="append", default=[])
    p.add_argument("--source-repo", default=None)
    p.add_argument("--build-job", default="build")
    p.add_argument("--summary-out", default=None)
    args = p.parse_args(argv)
    reasons = []
    workflow_text, provenance_data = "", None
    try:
        with open(args.workflow, encoding="utf-8") as fh:
            workflow_text = fh.read()
    except OSError as exc:
        reasons.append(f"cannot read workflow: {exc}")
    try:
        with open(args.provenance, encoding="utf-8") as fh:
            provenance_data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        reasons.append(f"cannot parse provenance JSON: {exc}")
    if reasons:
        summary = {"decision": "FAIL", "checks": [], "reasons": reasons}
    else:
        summary = evaluate(workflow_text, provenance_data,
                           args.image_digest, args.builder_allowlist,
                           args.source_repo, args.build_job)
    if args.summary_out:
        with open(args.summary_out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")
    print(f"{summary['decision']}: secretsless attested delivery gate")
    for check in summary["checks"]:
        print(f"  [{check['status'].upper()}] {check['name']}")
    for reason in summary["reasons"]:
        print(f"  - {reason}")
    return 0 if summary["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
