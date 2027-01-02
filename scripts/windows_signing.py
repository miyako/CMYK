#!/usr/bin/env python3
"""Fail-closed Windows Authenticode signing through miyako/4d-windows-signing.

Signing itself happens only in the central reusable workflow (Azure Trusted
Signing, fixed fourD-public publisher profile). This helper never signs and
holds no credentials: it validates the exact signed-artifact layout and
evidence binding returned by the service and installs the signed executable
next to the original build manifest. Every check fails closed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

REPOSITORY = "miyako/CMYK"
REPOSITORY_ID = "1445115076"
OWNER_ID = "1725068"
EXECUTABLE = "image-cmyk.exe"
# The central reusable workflow must be referenced by a full immutable SHA.
SERVICE_WORKFLOW_REF = ("miyako/4d-windows-signing/.github/workflows/"
                        "sign-windows.yml@64b109de5473650452815bffe045dc2006abfaf4")
SERVICE_WORKFLOW_SHA = SERVICE_WORKFLOW_REF.rsplit("@", 1)[1]
POLICY_REF = "miyako/4d-windows-signing@refs/heads/main"
HEX64 = re.compile(r"[0-9a-fA-F]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
MANIFEST = "build-manifest.json"
EVIDENCE = "signing-evidence.json"


class SigningError(RuntimeError):
    """Only fixed, non-sensitive diagnostic labels may cross this boundary."""


def require(condition, label):
    if not condition:
        raise SigningError(label)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def digest(value):
    require(isinstance(value, str) and HEX64.fullmatch(value), "value is not a SHA-256 digest")
    return value.lower()


def regular(path):
    require(not any(item.is_symlink() for item in (path, *path.parents)), "symlink path prohibited")
    require(path.is_file() and stat.S_ISREG(path.stat().st_mode), "required regular file missing")


def read_json(path):
    regular(path)
    require(path.stat().st_size <= 1_048_576, "evidence JSON exceeds the size limit")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError):
        raise SigningError("invalid evidence JSON") from None
    require(isinstance(value, dict), "evidence must be an object")
    return value


def verify_evidence(artifact_dir, expected_commit, repository, workflow_ref,
                    unsigned_artifact_id, unsigned_artifact_digest):
    """Validate the exact central-service signed artifact and its evidence."""
    root = Path(artifact_dir)
    require(not any(item.is_symlink() for item in (root, *root.parents)), "artifact dir symlinks prohibited")
    expected_paths = {"evidence.json", "original/" + EXECUTABLE, "signed/" + EXECUTABLE}
    actual = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
    require(actual == expected_paths, "unexpected signed artifact layout")
    evidence = read_json(root / "evidence.json")
    require(evidence.get("schema_version") == 1, "evidence schema is not 1")
    source = evidence.get("source")
    require(isinstance(source, dict), "evidence source is missing")
    require(source.get("repository") == repository, "evidence names an unexpected repository")
    require(str(source.get("repository_id")) == REPOSITORY_ID, "evidence repository id mismatch")
    require(str(source.get("owner_id")) == OWNER_ID, "evidence owner id mismatch")
    require(source.get("workflow_ref") == workflow_ref, "evidence caller workflow mismatch")
    require(source.get("service_workflow_ref") == SERVICE_WORKFLOW_REF,
            "evidence service workflow is not the pinned central revision")
    require(source.get("ref") == "refs/heads/main", "evidence was not produced from main")
    require(source.get("event") == "workflow_dispatch", "evidence event is not workflow_dispatch")
    require(isinstance(source.get("commit"), str) and HEX40.fullmatch(source.get("commit", ""))
            and source["commit"] == expected_commit, "evidence commit mismatch")
    require(str(source.get("run_id")) == os.environ.get("GITHUB_RUN_ID", "")
            and str(source.get("run_attempt")) == os.environ.get("GITHUB_RUN_ATTEMPT", ""),
            "evidence does not bind this exact workflow run attempt")
    require(str(source.get("artifact_id")) == str(unsigned_artifact_id or ""),
            "evidence does not bind the approved unsigned artifact id")
    require(digest(source.get("artifact_sha256")) == digest(unsigned_artifact_digest or ""),
            "evidence does not bind the approved unsigned artifact digest")
    require(source.get("policy_ref") == POLICY_REF, "evidence policy ref mismatch")
    require(isinstance(source.get("policy_sha"), str) and HEX40.fullmatch(source["policy_sha"]),
            "evidence policy revision is not a full commit SHA")
    files = evidence.get("files")
    require(isinstance(files, list) and len(files) == 1, "evidence must contain exactly one approved file")
    item = files[0]
    require(isinstance(item, dict) and item.get("path") == EXECUTABLE,
            "evidence names an unexpected executable")
    original = root / "original" / EXECUTABLE
    signed = root / "signed" / EXECUTABLE
    original_hash = sha256(original)
    signed_hash = sha256(signed)
    require(digest(item.get("original_sha256")) == original_hash, "evidence original hash mismatch")
    require(digest(item.get("signed_sha256")) == signed_hash, "evidence signed hash mismatch")
    require(original_hash != signed_hash, "signing did not alter the executable")
    signature = item.get("signature")
    require(isinstance(signature, dict), "signature evidence is missing")
    require(signature.get("valid") is True and signature.get("timestamped") is True,
            "Authenticode signature or secure timestamp validation failed")
    require(isinstance(signature.get("subject"), str) and signature["subject"],
            "signer subject evidence is missing")
    require(isinstance(signature.get("profile_eku"), str) and signature["profile_eku"],
            "publisher profile EKU evidence is missing")
    require(HEX64.fullmatch(signature.get("signer_root_sha256", "") or "")
            and HEX64.fullmatch(signature.get("timestamp_root_sha256", "") or ""),
            "signer or timestamp root SHA-256 evidence is missing")
    return {"path": EXECUTABLE, "original_sha256": original_hash, "signed_sha256": signed_hash,
            "subject": signature["subject"], "commit": source["commit"],
            "service_workflow_ref": SERVICE_WORKFLOW_REF, "policy_sha": source["policy_sha"]}


def ci_context(expected_commit):
    """Caller identity from the workflow environment, validated against the pinned repository."""
    require(os.environ.get("GITHUB_ACTIONS") == "true", "GitHub Actions environment required")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "unexpected signing repository")
    require(isinstance(expected_commit, str) and HEX40.fullmatch(expected_commit),
            "expected full commit SHA required")
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF", "")
    prefix = REPOSITORY + "/.github/workflows/"
    require(workflow_ref.startswith(prefix) and workflow_ref.endswith("@refs/heads/main"),
            "caller workflow ref must identify the approved workflow and main branch")
    unsigned_id = os.environ.get("UNSIGNED_ARTIFACT_ID", "")
    unsigned_digest = os.environ.get("UNSIGNED_ARTIFACT_DIGEST", "")
    require(re.fullmatch(r"[1-9][0-9]*", unsigned_id) and HEX64.fullmatch(unsigned_digest),
            "approved unsigned artifact id and digest required")
    return REPOSITORY, workflow_ref, unsigned_id, unsigned_digest


def verify_command(args):
    """Canary mode: validate a downloaded signed artifact without installing it."""
    repository, workflow_ref, unsigned_id, unsigned_digest = ci_context(args.expected_sha)
    details = verify_evidence(args.artifact_dir, args.expected_sha, repository, workflow_ref,
                              unsigned_id, unsigned_digest)
    print(json.dumps({"result": "passed", **details}))


def install_command(args):
    """Publish mode: verify the signed artifact and install it beside the manifest."""
    repository, workflow_ref, unsigned_id, unsigned_digest = ci_context(args.expected_sha)
    details = verify_evidence(args.signed_dir, args.expected_sha, repository, workflow_ref,
                              unsigned_id, unsigned_digest)
    unsigned_dir = Path(args.unsigned_dir)
    executable = unsigned_dir / EXECUTABLE
    manifest = read_json(unsigned_dir / MANIFEST)
    require(manifest.get("binary_sha256") == details["original_sha256"],
            "unsigned executable differs from the native build manifest")
    original_hash = sha256(executable)
    require(original_hash == details["original_sha256"],
            "downloaded unsigned executable differs from the signed original")
    regular(executable)
    staged = executable.with_name(EXECUTABLE + ".signed")
    require(not staged.exists() and not staged.is_symlink(), "signed staging file already exists")
    staged.write_bytes((Path(args.signed_dir) / "signed" / EXECUTABLE).read_bytes())
    staged.chmod(0o755)
    os.replace(staged, executable)
    require(sha256(executable) == details["signed_sha256"], "installed executable hash mismatch")
    evidence_source = Path(args.signed_dir) / "evidence.json"
    regular(evidence_source)
    installed = unsigned_dir / EVIDENCE
    require(not installed.exists() and not installed.is_symlink(), "signing evidence already installed")
    installed.write_bytes(evidence_source.read_bytes())
    print(json.dumps({"result": "installed", **details}))


def attest(root, expected_sha):
    """Re-validate installed signing evidence against the exact built bytes (macOS signer side)."""
    root = Path(root)
    build = root / "build" / "windows-x64"
    evidence = read_json(build / EVIDENCE)
    require(evidence.get("schema_version") == 1, "installed evidence schema is not 1")
    source = evidence.get("source")
    require(isinstance(source, dict) and isinstance(source.get("commit"), str)
            and HEX40.fullmatch(source["commit"]), "installed evidence commit is invalid")
    require(source.get("service_workflow_ref") == SERVICE_WORKFLOW_REF,
            "installed evidence service workflow is not the pinned central revision")
    require(isinstance(source.get("policy_sha"), str) and HEX40.fullmatch(source["policy_sha"]),
            "installed evidence policy revision is not a full commit SHA")
    files = evidence.get("files")
    require(isinstance(files, list) and len(files) == 1, "installed evidence must contain one file")
    item = files[0]
    require(isinstance(item, dict) and item.get("path") == EXECUTABLE,
            "installed evidence names an unexpected executable")
    signature = item.get("signature")
    require(isinstance(signature, dict) and signature.get("valid") is True
            and signature.get("timestamped") is True and signature.get("subject"),
            "installed evidence signature or timestamp validation failed")
    require(HEX64.fullmatch(signature.get("signer_root_sha256", "") or "")
            and HEX64.fullmatch(signature.get("timestamp_root_sha256", "") or ""),
            "installed evidence root SHA-256 validation failed")
    executable = build / EXECUTABLE
    manifest = read_json(build / MANIFEST)
    require(digest(item.get("original_sha256")) == manifest.get("binary_sha256"),
            "installed evidence original bytes differ from the native build manifest")
    signed_hash = sha256(executable)
    require(digest(item.get("signed_sha256")) == signed_hash,
            "built Windows executable differs from the signed bytes")
    require(signed_hash != manifest.get("binary_sha256"), "Windows executable is not the signed derivative")
    return {"path": EXECUTABLE, "original_sha256": manifest["binary_sha256"],
            "signed_sha256": signed_hash, "subject": signature["subject"],
            "service_workflow_ref": SERVICE_WORKFLOW_REF, "policy_sha": source["policy_sha"],
            "commit": source["commit"]}


def manifest_command(args):
    """Publish intake: bind the downloaded unsigned artifact to the release revision."""
    from build_provenance import commit, verify
    root = Path(args.root).absolute()
    executable = Path(args.unsigned_dir).absolute() / EXECUTABLE
    status = verify(root, "windows-x64", executable)
    require(status.get("commit") == commit(root) == args.expected_sha,
            "unsigned Windows artifact was not built from the release commit")
    print(json.dumps({"result": "verified", "target": "windows-x64", "commit": status["commit"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true", help="validate a downloaded signed artifact")
    mode.add_argument("--install", action="store_true", help="verify and install the signed executable")
    mode.add_argument("--attest", action="store_true", help="re-validate installed evidence")
    mode.add_argument("--manifest", action="store_true", help="verify an unsigned artifact manifest")
    parser.add_argument("--artifact-dir", type=Path, help="downloaded central-service artifact")
    parser.add_argument("--signed-dir", type=Path, help="downloaded central-service artifact")
    parser.add_argument("--unsigned-dir", type=Path, default="build/windows-x64")
    parser.add_argument("--expected-sha")
    args = parser.parse_args()
    try:
        if args.verify:
            require(args.artifact_dir is not None, "--verify requires --artifact-dir")
            require(args.signed_dir is None, "--verify accepts --artifact-dir only")
            verify_command(args)
        elif args.install:
            require(args.signed_dir is not None, "--install requires --signed-dir")
            require(args.artifact_dir is None, "--install accepts --signed-dir only")
            install_command(args)
        elif args.attest:
            require(args.expected_sha is not None, "--attest requires --expected-sha")
            require(all(value is None for value in (args.artifact_dir, args.signed_dir)),
                    "--attest accepts --root and --expected-sha only")
            print(json.dumps({"result": "attested", **attest(args.root, args.expected_sha)}))
        else:
            require(args.expected_sha is not None, "--manifest requires --expected-sha")
            manifest_command(args)
    except SigningError as error:
        parser.exit(2, "windows signing evidence rejected: " + str(error) + "\n")


if __name__ == "__main__":
    main()
