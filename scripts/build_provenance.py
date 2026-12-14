"""Content identity for same-source CLI builds, independent of checkout directory."""
import hashlib
import json
from pathlib import Path
import re
import subprocess


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_digest(root):
    root = Path(root).resolve()
    files = [root / "template.json", root / "package.json"]
    files += [root / "scripts" / name for name in ("build_cli.py", "build_dependencies.py")
              if (root / "scripts" / name).is_file()]
    files += sorted((path for path in (root / "cli").rglob("*")
                     if path.is_file() and path.relative_to(root / "cli").parts[0] not in {"target", "build"}),
                    key=lambda path: path.relative_to(root).as_posix())
    digest = hashlib.sha256()
    for path in files:
        if any(parent.is_symlink() for parent in [path, *path.parents]):
            raise ValueError("CLI source inputs must not traverse symlinks")
        digest.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def commit(root):
    result = subprocess.run(["git", "rev-parse", "--show-toplevel", "HEAD"], cwd=root, capture_output=True, text=True)
    if result.returncode:
        return None  # Disposable Use-this-template validation fixtures may have no .git.
    lines = result.stdout.splitlines()
    if len(lines) != 2 or Path(lines[0]).resolve() != Path(root).resolve():
        return None
    return lines[1]


def record(root, target, executable, tested, toolchain, dependencies=None):
    status = {"schema": 1, "target": target, "source_sha256": source_digest(root),
              "commit": commit(root), "binary_sha256": sha256(executable),
              "execution": "passed" if tested else "not_run", "toolchain": toolchain}
    if dependencies is not None:
        status["dependencies"] = dependencies
    executable.with_name("build-manifest.json").write_text(json.dumps(status, indent=2) + "\n")
    return status


def read_signed_evidence(target, status, manifest, executable, actual):
    """Fail-closed acceptance of a centrally signed Windows executable.

    The adjacent signing-evidence.json is the byte-identical copy of the
    miyako/4d-windows-signing evidence.json. It must bind the manifest's
    original binary to the current signed bytes with a validated, timestamped
    Authenticode signature. An absent file keeps the strict unsigned contract.
    """
    evidence_path = manifest.with_name("signing-evidence.json")
    if not evidence_path.is_file() or evidence_path.is_symlink():
        raise ValueError("stale or mixed-source CLI build manifest: " + target)
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        source = evidence["source"]
        item = evidence["files"][0]
        signature = item["signature"]
        service = source["service_workflow_ref"]
        policy = source["policy_sha"]
        original = item["original_sha256"]
        signed = item["signed_sha256"]
        subject = signature["subject"]
        roots = (signature["signer_root_sha256"], signature["timestamp_root_sha256"])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        raise ValueError("invalid Windows signing evidence: " + target) from None
    hex64 = re.compile(r"[0-9a-fA-F]{64}")
    hex40 = re.compile(r"[0-9a-f]{40}")
    if (evidence.get("schema_version") != 1 or target != "windows-x64"
            or not isinstance(subject, str) or not subject
            or item.get("path") != executable.name
            or original != status.get("binary_sha256") or signed != actual
            or original == signed
            or signature.get("valid") is not True or signature.get("timestamped") is not True
            or not isinstance(service, str) or not hex40.fullmatch(service.rsplit("@", 1)[-1])
            or not hex40.fullmatch(policy or "") or any(not hex64.fullmatch(root or "") for root in roots)):
        raise ValueError("Windows signing evidence does not bind the built executable: " + target)
    return evidence


def verify(root, target, executable):
    manifest = executable.with_name("build-manifest.json")
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError("missing build-manifest.json; rebuild all targets from the current source")
    status = json.loads(manifest.read_text())
    actual = sha256(executable)
    if (status.get("target") != target or status.get("source_sha256") != source_digest(root)
            or status.get("commit") != commit(root)):
        raise ValueError("stale or mixed-source CLI build manifest: " + target)
    if status.get("binary_sha256") != actual:
        read_signed_evidence(target, status, manifest, executable, actual)
    return status
