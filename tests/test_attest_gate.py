import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import attest_gate as gate  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
FIX = os.path.join(ROOT, "fixtures")
BUILDER = ("https://github.com/slsa-framework/slsa-github-generator/"
           ".github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0")
DIGEST = "sha256:" + "a" * 64


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


class WorkflowTests(unittest.TestCase):
    def test_healthy_workflow_passes(self):
        self.assertEqual(gate.check_workflow(
            load("healthy.workflow.yml")), [])

    def test_tag_pin_fails(self):
        reasons = gate.check_workflow(load("broken-tag-pin.workflow.yml"))
        self.assertTrue(any("mutable ref" in r for r in reasons))

    def test_long_lived_secret_and_write_all_fail(self):
        reasons = gate.check_workflow(
            load("broken-long-lived-secret.workflow.yml"))
        self.assertTrue(any("AWS_ACCESS_KEY_ID" in r for r in reasons))
        self.assertTrue(any("write-all" in r for r in reasons))

    def test_missing_id_token_fails(self):
        text = load("healthy.workflow.yml").replace(
            "      id-token: write\n", "")
        self.assertTrue(any("id-token" in r
                            for r in gate.check_workflow(text)))

    def test_id_token_at_top_level_fails(self):
        text = ("name: x\npermissions:\n  id-token: write\n"
                "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
                "    permissions:\n      id-token: write\n"
                "    steps:\n      - run: echo hi\n")
        self.assertTrue(any("outside the build job" in r
                            for r in gate.check_workflow(text)))

    def test_id_token_in_other_job_fails(self):
        text = load("healthy.workflow.yml") + (
            "  deploy:\n    runs-on: ubuntu-latest\n"
            "    permissions:\n      id-token: write\n"
            "    steps:\n      - run: echo hi\n")
        self.assertTrue(any("outside the build job" in r
                            for r in gate.check_workflow(text)))

    def test_empty_workflow_fails(self):
        self.assertTrue(gate.check_workflow(""))

    def test_unpinned_action_fails(self):
        text = load("healthy.workflow.yml").replace(
            "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "actions/checkout")
        self.assertTrue(any("not pinned" in r
                            for r in gate.check_workflow(text)))


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.healthy = json.loads(load("healthy.provenance.json"))

    def check(self, data, digest=DIGEST, repo="github.com/example/app"):
        return gate.check_provenance(data, digest, [BUILDER], repo)

    def test_healthy_provenance_passes(self):
        self.assertEqual(self.check(self.healthy), [])

    def test_digest_mismatch_fails(self):
        data = json.loads(load("broken-digest-mismatch.provenance.json"))
        self.assertTrue(any("does not match" in r
                            for r in self.check(data)))

    def test_untrusted_builder_fails(self):
        data = json.loads(load("broken-untrusted-builder.provenance.json"))
        self.assertTrue(any("untrusted builder" in r
                            for r in self.check(data)))

    def test_missing_build_type_fails(self):
        data = copy.deepcopy(self.healthy)
        del data["predicate"]["buildDefinition"]["buildType"]
        self.assertTrue(any("buildType" in r for r in self.check(data)))

    def test_wrong_source_repo_fails(self):
        self.assertTrue(any("source repo" in r for r in self.check(
            self.healthy, repo="github.com/other/repo")))

    def test_material_without_commit_fails(self):
        data = copy.deepcopy(self.healthy)
        data["predicate"]["buildDefinition"][
            "resolvedDependencies"][0]["digest"] = {}
        self.assertTrue(any("source repo" in r for r in self.check(data)))

    def test_malformed_provenance_fails_closed(self):
        self.assertTrue(self.check("not a dict"))
        self.assertTrue(self.check({}))
        self.assertTrue(self.check(self.healthy, digest="sha256:xyz"))

    def test_slsa_v02_shape_supported(self):
        data = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [{"name": "img", "digest": {"sha256": "a" * 64}}],
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "predicate": {
                "buildType": "https://example.com/build@v1",
                "builder": {"id": BUILDER},
                "materials": [{
                    "uri": "git+https://github.com/example/app",
                    "digest": {"gitCommit": "0" * 40}}],
            },
        }
        self.assertEqual(self.check(data), [])


class CliTests(unittest.TestCase):
    def run_cli(self, workflow, provenance):
        with tempfile.TemporaryDirectory() as tmp:
            summary = os.path.join(tmp, "summary.json")
            code = gate.main([
                "--workflow", os.path.join(FIX, workflow),
                "--provenance", os.path.join(FIX, provenance),
                "--image-digest", DIGEST,
                "--builder-allowlist", BUILDER,
                "--source-repo", "github.com/example/app",
                "--summary-out", summary])
            with open(summary, encoding="utf-8") as fh:
                return code, json.load(fh)

    def test_cli_healthy_passes_exit_0(self):
        code, summary = self.run_cli("healthy.workflow.yml",
                                     "healthy.provenance.json")
        self.assertEqual(code, 0)
        self.assertEqual(summary["decision"], "PASS")

    def test_cli_broken_fails_exit_1(self):
        code, summary = self.run_cli(
            "broken-tag-pin.workflow.yml",
            "broken-digest-mismatch.provenance.json")
        self.assertEqual(code, 1)
        self.assertEqual(summary["decision"], "FAIL")
        self.assertGreaterEqual(len(summary["reasons"]), 2)

    def test_cli_missing_files_fail_closed(self):
        code = gate.main([
            "--workflow", "/nonexistent.yml",
            "--provenance", "/nonexistent.json",
            "--image-digest", DIGEST])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
