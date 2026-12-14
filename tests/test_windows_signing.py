"""Fail-closed tests for central-service Windows signing evidence handling."""
import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import windows_signing
import build_provenance


COMMIT = "a" * 40
SERVICE = windows_signing.SERVICE_WORKFLOW_REF
DIGEST = "b" * 64
SUBJECT = "CN=株式会社フォーディー・ジャパン"


class Signing(unittest.TestCase):
    def setUp(self):
        self.counter = 0
        self.temporary = tempfile.TemporaryDirectory(prefix=".windows-signing-test-", dir=ROOT)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.original = b"MZ" + b"original bytes"
        self.signed = b"MZ" + b"signed bytes"

    def artifact_directory(self):
        self.counter += 1
        return self.root / ("artifact-" + str(self.counter))

    def write_signed_artifact(self, directory=None):
        directory = directory or self.artifact_directory()
        (directory / "original").mkdir(parents=True)
        (directory / "signed").mkdir(parents=True)
        (directory / "original" / "image-cmyk.exe").write_bytes(self.original)
        (directory / "signed" / "image-cmyk.exe").write_bytes(self.signed)
        (directory / "evidence.json").write_text(json.dumps(self.evidence()) + "\n")
        return directory

    def evidence(self):
        return {
            "schema_version": 1,
            "source": {"schema_version": 1, "repository": windows_signing.REPOSITORY,
                       "repository_id": windows_signing.REPOSITORY_ID,
                       "owner_id": windows_signing.OWNER_ID,
                       "workflow_ref": windows_signing.REPOSITORY
                                       + "/.github/workflows/publish.yml@refs/heads/main",
                       "service_workflow_ref": SERVICE, "ref": "refs/heads/main",
                       "event": "workflow_dispatch", "commit": COMMIT,
                       "run_id": "12345", "run_attempt": "1", "artifact_id": "987",
                       "artifact_sha256": DIGEST, "policy_ref": windows_signing.POLICY_REF,
                       "policy_sha": "d" * 40},
            "files": [{"path": "image-cmyk.exe",
                       "original_sha256": hashlib.sha256(self.original).hexdigest(),
                       "signed_sha256": hashlib.sha256(self.signed).hexdigest(),
                       "signature": {"valid": True, "timestamped": True, "subject": SUBJECT,
                                     "profile_eku": "1.3.6.1.4.1.311.97",
                                     "signer_root_sha256": "e" * 64,
                                     "timestamp_root_sha256": "e" * 64}}],
        }

    def env(self, workflow=None):
        return {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": windows_signing.REPOSITORY,
                "GITHUB_WORKFLOW_REF": workflow or (windows_signing.REPOSITORY
                                                    + "/.github/workflows/publish.yml@refs/heads/main"),
                "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "1",
                "UNSIGNED_ARTIFACT_ID": "987", "UNSIGNED_ARTIFACT_DIGEST": DIGEST}


class VerifyTests(Signing):
    def verify(self, directory):
        with patch.dict(os.environ, self.env(), clear=False):
            return windows_signing.verify_evidence(directory, COMMIT, windows_signing.REPOSITORY,
                                                   self.env()["GITHUB_WORKFLOW_REF"], "987", DIGEST)

    def test_complete_evidence_binds_exact_original_and_signed_bytes(self):
        details = self.verify(self.write_signed_artifact())
        self.assertEqual(details["original_sha256"], hashlib.sha256(self.original).hexdigest())
        self.assertEqual(details["signed_sha256"], hashlib.sha256(self.signed).hexdigest())
        self.assertEqual(details["subject"], SUBJECT)
        self.assertEqual(details["service_workflow_ref"], SERVICE)
        self.assertEqual(details["commit"], COMMIT)

    def test_every_source_binding_and_signature_field_fails_closed(self):
        def source(key, value):
            return lambda evidence: evidence["source"].__setitem__(key, value)

        def signature(key, value):
            return lambda evidence: evidence["files"][0]["signature"].__setitem__(key, value)

        def item(key, value):
            return lambda evidence: evidence["files"][0].__setitem__(key, value)

        cases = [
            ("schema", lambda e: e.update(schema_version=2)),
            ("repository", source("repository", "someone/CMYK")),
            ("repository-id", source("repository_id", 999)),
            ("owner", source("owner_id", "999")),
            ("workflow", source("workflow_ref",
                                windows_signing.REPOSITORY + "/.github/workflows/other.yml@refs/heads/main")),
            ("service", source("service_workflow_ref", SERVICE + "0")),
            ("ref", source("ref", "refs/heads/feature")),
            ("event", source("event", "push")),
            ("commit", source("commit", "f" * 40)),
            ("run", source("run_id", "99999")),
            ("run-attempt", source("run_attempt", "2")),
            ("artifact-id", source("artifact_id", "111")),
            ("artifact-digest", source("artifact_sha256", "0" * 64)),
            ("policy-ref", source("policy_ref", "other@refs/heads/main")),
            ("policy-sha", source("policy_sha", "main")),
            ("files-empty", lambda e: e.update(files=[])),
            ("files-extra", lambda e: e["files"].append(dict(e["files"][0]))),
            ("path", item("path", "other.exe")),
            ("original-hash", item("original_sha256", "0" * 64)),
            ("signed-hash", item("signed_sha256", "0" * 64)),
            ("signature-invalid", signature("valid", False)),
            ("no-timestamp", signature("timestamped", False)),
            ("no-subject", signature("subject", "")),
            ("no-eku", signature("profile_eku", "")),
            ("bad-root", signature("signer_root_sha256", "e" * 63)),
            ("bad-timestamp-root", signature("timestamp_root_sha256", "")),
        ]
        for name, change in cases:
            with self.subTest(change=name):
                directory = self.write_signed_artifact()
                evidence = json.loads((directory / "evidence.json").read_text())
                change(evidence)
                (directory / "evidence.json").write_text(json.dumps(evidence) + "\n")
                with self.assertRaises(windows_signing.SigningError):
                    self.verify(directory)

    def test_layout_bytes_and_json_fail_closed(self):
        cases = [
            ("extra-file", lambda d: (d / "README.txt").write_bytes(b"extra")),
            ("missing-original", lambda d: (d / "original" / "image-cmyk.exe").unlink()),
            ("missing-signed", lambda d: (d / "signed" / "image-cmyk.exe").unlink()),
            ("extra-directory-file", lambda d: (d / "original" / "extra.exe").write_bytes(b"x")),
            ("unchanged-bytes", lambda d: (d / "signed" / "image-cmyk.exe").write_bytes(self.original)),
            ("tampered-original", lambda d: (d / "original" / "image-cmyk.exe")
                                            .write_bytes(self.original + b"x")),
            ("tampered-signed", lambda d: (d / "signed" / "image-cmyk.exe")
                                          .write_bytes(self.signed + b"x")),
            ("invalid-json", lambda d: (d / "evidence.json").write_text("{")),
            ("array-json", lambda d: (d / "evidence.json").write_text("[]")),
        ]
        for name, change in cases:
            with self.subTest(change=name):
                directory = self.write_signed_artifact()
                change(directory)
                with self.assertRaises(windows_signing.SigningError):
                    self.verify(directory)

    def test_run_identity_fails_closed(self):
        directory = self.write_signed_artifact()
        for name, environment in (
            ("run", {**self.env(), "GITHUB_RUN_ID": "99999"}),
            ("attempt", {**self.env(), "GITHUB_RUN_ATTEMPT": "2"}),
            ("missing-artifact-id", {**self.env(), "UNSIGNED_ARTIFACT_ID": ""}),
            ("bad-artifact-digest", {**self.env(), "UNSIGNED_ARTIFACT_DIGEST": "nope"}),
        ):
            with self.subTest(change=name):
                with patch.dict(os.environ, environment, clear=False):
                    with self.assertRaises(windows_signing.SigningError):
                        windows_signing.verify_evidence(directory, COMMIT, windows_signing.REPOSITORY,
                                                        environment["GITHUB_WORKFLOW_REF"],
                                                        environment["UNSIGNED_ARTIFACT_ID"],
                                                        environment["UNSIGNED_ARTIFACT_DIGEST"])

    def test_ci_context_fails_closed(self):
        for name, expected in (("bad-sha", "deadbeef"), ("empty-sha", None)):
            with self.subTest(change=name):
                with patch.dict(os.environ, self.env(), clear=False):
                    with self.assertRaises(windows_signing.SigningError):
                        windows_signing.ci_context(expected)

    def cli(self, mode, directory, stderr):
        environment = self.env()
        with patch.dict(os.environ, environment, clear=False), \
                patch.object(sys, "argv", ["windows_signing.py", mode,
                                           "--artifact-dir" if mode == "--verify" else "--signed-dir",
                                           str(directory),
                                           "--expected-sha", COMMIT]), \
                redirect_stderr(stderr):
            windows_signing.main()

    def test_cli_verify_prints_details(self):
        directory = self.write_signed_artifact()
        output = io.StringIO()
        with patch.dict(os.environ, self.env(), clear=False), \
                patch.object(sys, "argv", ["windows_signing.py", "--verify",
                                           "--artifact-dir", str(directory),
                                           "--expected-sha", COMMIT]), \
                redirect_stdout(output):
            windows_signing.main()
        details = json.loads(output.getvalue())
        self.assertEqual(details["result"], "passed")

    def test_cli_verify_rejects_with_exit_code_two(self):
        directory = self.write_signed_artifact()
        (directory / "evidence.json").unlink()
        stderr = io.StringIO()
        with self.assertRaises(SystemExit) as exited:
            self.cli("--verify", directory, stderr)
        self.assertEqual(exited.exception.code, 2)
        self.assertIn("windows signing evidence rejected", stderr.getvalue())
        self.assertNotIn(hashlib.sha256(self.original).hexdigest(), stderr.getvalue())


class InstallTests(Signing):
    def build(self):
        build = self.root / "build" / "windows-x64"
        build.mkdir(parents=True)
        manifest = {"schema": 1, "target": "windows-x64",
                    "binary_sha256": hashlib.sha256(self.original).hexdigest()}
        (build / "build-manifest.json").write_text(json.dumps(manifest))
        executable = build / "image-cmyk.exe"
        executable.write_bytes(self.original)
        executable.chmod(0o644)
        return build

    def install(self, signed_dir=None, unsigned_dir=None, stdout=None, stderr=None):
        signed_dir = signed_dir or self.write_signed_artifact()
        unsigned_dir = unsigned_dir or self.build()
        with patch.dict(os.environ, self.env(), clear=False), \
                patch.object(sys, "argv", ["windows_signing.py", "--install",
                                           "--signed-dir", str(signed_dir),
                                           "--unsigned-dir", str(unsigned_dir),
                                           "--expected-sha", COMMIT]), \
                redirect_stdout(stdout or io.StringIO()), \
                redirect_stderr(stderr or io.StringIO()):
            windows_signing.main()
        return unsigned_dir

    def test_install_replaces_executable_and_records_evidence(self):
        output = io.StringIO()
        build = self.install(stdout=output)
        self.assertEqual((build / "image-cmyk.exe").read_bytes(), self.signed)
        self.assertTrue((build / "image-cmyk.exe").stat().st_mode & stat.S_IXUSR)
        installed = json.loads((build / "signing-evidence.json").read_text())
        self.assertEqual(installed["schema_version"], 1)
        self.assertEqual(json.loads(output.getvalue())["result"], "installed")
        self.assertFalse((build / "image-cmyk.exe.signed").exists())

    def test_install_rejects_executable_that_differs_from_manifest(self):
        build = self.build()
        (build / "image-cmyk.exe").write_bytes(self.original + b"tampered")
        stderr = io.StringIO()
        with self.assertRaises(SystemExit) as exited:
            self.install(unsigned_dir=build, stderr=stderr)
        self.assertEqual(exited.exception.code, 2)
        self.assertIn("windows signing evidence rejected", stderr.getvalue())
        self.assertEqual((build / "image-cmyk.exe").read_bytes(), self.original + b"tampered")
        self.assertFalse((build / "signing-evidence.json").exists())

    def test_install_rejects_missing_manifest(self):
        build = self.build()
        (build / "build-manifest.json").unlink()
        with self.assertRaises(SystemExit) as exited:
            self.install(unsigned_dir=build)
        self.assertEqual(exited.exception.code, 2)


class AttestTests(Signing):
    def installed(self):
        build = self.root / "build" / "windows-x64"
        if build.exists():
            shutil.rmtree(build)
        build.mkdir(parents=True)
        (build / "image-cmyk.exe").write_bytes(self.signed)
        (build / "build-manifest.json").write_text(json.dumps(
            {"schema": 1, "target": "windows-x64", "binary_sha256": hashlib.sha256(self.original).hexdigest()}))
        (build / "signing-evidence.json").write_text(json.dumps(self.evidence()) + "\n")
        return build

    def test_attest_binds_manifest_original_and_installed_signed_bytes(self):
        self.installed()
        details = windows_signing.attest(self.root, COMMIT)
        self.assertEqual(details["original_sha256"], hashlib.sha256(self.original).hexdigest())
        self.assertEqual(details["signed_sha256"], hashlib.sha256(self.signed).hexdigest())
        self.assertEqual(details["service_workflow_ref"], SERVICE)

    def test_attest_rejects_tampered_unsigned_or_invalid_evidence(self):
        for change in ("tampered", "unsigned", "invalid-signature", "wrong-commit"):
            with self.subTest(change=change):
                self.installed()
                build = self.root / "build" / "windows-x64"
                evidence = json.loads((build / "signing-evidence.json").read_text())
                if change == "tampered":
                    (build / "image-cmyk.exe").write_bytes(self.signed + b"x")
                elif change == "unsigned":
                    (build / "image-cmyk.exe").write_bytes(self.original)
                elif change == "invalid-signature":
                    evidence["files"][0]["signature"]["valid"] = False
                else:
                    evidence["source"]["commit"] = "f" * 40
                if change in ("invalid-signature", "wrong-commit"):
                    (build / "signing-evidence.json").write_text(json.dumps(evidence) + "\n")
                with self.assertRaises(windows_signing.SigningError):
                    windows_signing.attest(self.root, COMMIT)


class ProvenanceTests(Signing):
    def manifest(self, target="windows-x64", executable_name="image-cmyk.exe"):
        (self.root / "template.json").write_text("{}")
        (self.root / "package.json").write_text('{"name":"CMYK"}')
        build = self.root / "build" / target
        if build.exists():
            shutil.rmtree(build)
        build.mkdir(parents=True)
        status = {"schema": 1, "target": target,
                  "source_sha256": build_provenance.source_digest(self.root),
                  "commit": None, "binary_sha256": hashlib.sha256(self.original).hexdigest(),
                  "execution": "passed"}
        (build / "build-manifest.json").write_text(json.dumps(status))
        executable = build / executable_name
        executable.write_bytes(self.signed)
        (build / "signing-evidence.json").write_text(json.dumps(self.evidence()) + "\n")
        return build

    def test_verify_accepts_evidence_bound_signed_executable(self):
        build = self.manifest()
        status = build_provenance.verify(self.root, "windows-x64", build / "image-cmyk.exe")
        self.assertEqual(status["binary_sha256"], hashlib.sha256(self.original).hexdigest())

    def test_verify_keeps_strict_contract_without_evidence(self):
        build = self.manifest()
        (build / "signing-evidence.json").unlink()
        with self.assertRaisesRegex(ValueError, "stale or mixed-source"):
            build_provenance.verify(self.root, "windows-x64", build / "image-cmyk.exe")

    def test_verify_rejects_invalid_or_unbinding_evidence(self):
        for change in ("tampered", "no-timestamp", "no-subject", "bad-service", "bad-policy"):
            with self.subTest(change=change):
                build = self.manifest()
                evidence = json.loads((build / "signing-evidence.json").read_text())
                if change == "tampered":
                    (build / "image-cmyk.exe").write_bytes(self.signed + b"tampered")
                elif change == "no-timestamp":
                    evidence["files"][0]["signature"]["timestamped"] = False
                elif change == "no-subject":
                    evidence["files"][0]["signature"]["subject"] = ""
                elif change == "bad-service":
                    evidence["source"]["service_workflow_ref"] = "service@main"
                else:
                    evidence["source"]["policy_sha"] = "main"
                (build / "signing-evidence.json").write_text(json.dumps(evidence) + "\n")
                with self.assertRaisesRegex(ValueError, "signing evidence"):
                    build_provenance.verify(self.root, "windows-x64", build / "image-cmyk.exe")

    def test_verify_rejects_signed_evidence_for_macos_target(self):
        build = self.manifest(target="macos-arm64", executable_name="image-cmyk")
        with self.assertRaisesRegex(ValueError, "signing evidence"):
            build_provenance.verify(self.root, "macos-arm64", build / "image-cmyk")

    def test_verify_rejects_symlinked_evidence(self):
        build = self.manifest()
        external = self.root / "external-evidence.json"
        (build / "signing-evidence.json").replace(external)
        (build / "signing-evidence.json").symlink_to(external)
        with self.assertRaisesRegex(ValueError, "stale or mixed-source"):
            build_provenance.verify(self.root, "windows-x64", build / "image-cmyk.exe")


if __name__ == "__main__":
    unittest.main()
