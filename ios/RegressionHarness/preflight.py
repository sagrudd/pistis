#!/usr/bin/env python3
"""Read-only source/tool preflight, never a service or release admission check."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
POLICY_PARENT = "ef00ff34efbb9cfeac9298c9c77f1dc9694162cd"
COMBINED_RECIPE_SHA256 = "5bccf01114fa01603f7cb1bae533899e5a16239962970f61e1e3c347c04dfc4a"
COMBINED_WIRING_PATHS = {
    "ios/RegressionHarness/README.md",
    "ios/RegressionHarness/preflight.py",
    "ios/RegressionHarness/recipe.int07-p549.json",
    "ios/RegressionHarness/run-source-regressions.sh",
}


def approved_dependency_policy(baseline):
    return baseline.replace(
        b'[bans]\nmultiple-versions = "warn"\n',
        b'[bans]\nmultiple-versions = "warn"\nmultiple-versions-include-dev = true\n',
    ).replace(b"[licenses]\n", b"[licenses]\ninclude-dev = true\n")


def dependency_policy(pistis):
    try:
        baseline = subprocess.run(
            ["git", "-C", str(pistis), "show", f"{POLICY_PARENT}:deny.toml"],
            capture_output=True, check=True, timeout=5,
        ).stdout
        actual = (pistis / "deny.toml").read_bytes()
        return {
            "matches_approved_coverage_only_policy": actual == approved_dependency_policy(baseline),
            "sha256": hashlib.sha256(actual).hexdigest(),
        }
    except (OSError, subprocess.SubprocessError):
        return {"matches_approved_coverage_only_policy": False, "sha256": None}


def integrated_source_inputs(pistis, recipe=None):
    """Pin integration deltas without treating this developer recipe as authority."""
    denied = {"matches_pinned_integrated_source": False}

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(pistis), *args],
            capture_output=True, check=True, timeout=5,
        ).stdout

    try:
        if recipe is None:
            recipe = json.loads((HERE / "recipe.json").read_text(encoding="utf-8"))
        baseline = recipe["integrated_source_baseline"]
        revision = baseline["revision"]
        expected = baseline["source_blobs"]
        if git("rev-parse", f"{revision}^{{tree}}").decode().strip() != baseline["tree"]:
            return denied
        git("merge-base", "--is-ancestor", revision, "HEAD")
        changed = git(
            "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", revision,
            "--", "ios/PistisApp", "ios/PistisCore", ".mnemosyne/expedition.json",
        ).decode().rstrip("\0").split("\0")
        if set(changed) != set(expected):
            return denied
        for path, blob in expected.items():
            entry = git("ls-tree", "HEAD", "--", path).decode()
            local = pistis / path
            if (
                entry != f"100644 blob {blob}\t{path}\n"
                or local.is_symlink()
                or local.stat().st_mode & 0o111
                or git("hash-object", "--no-filters", "--", path).decode().strip() != blob
            ):
                return denied
        return {"matches_pinned_integrated_source": True}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return denied


def swift_toolchain():
    if shutil.which("swift"):
        return {"available": True, "on_path": True}
    candidates = [
        Path.home() / ".local/share/swiftly/bin/swift",
        Path(os.environ.get("SWIFTLY_HOME", "/nonexistent")) / "bin/swift",
    ]
    return {
        "available": any(path.is_file() and os.access(path, os.X_OK) for path in candidates),
        "on_path": False,
    }


def git_observation(repository, *, include_untracked=False):
    if not (repository / ".git").exists():
        return {"head": None, "clean": None}
    status_args = ["status", "--porcelain=v1"]
    if include_untracked:
        status_args.extend(("--untracked-files=all", "--ignored=matching"))
    try:
        head = subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "HEAD"],
            capture_output=True, check=True, timeout=5,
        ).stdout.decode("ascii").strip()
        status = subprocess.run(
            ["git", "-C", str(repository), *status_args],
            capture_output=True, check=True, timeout=5,
        ).stdout
        return {
            "head": head if len(head) == 40 and all(c in "0123456789abcdef" for c in head) else None,
            "clean": not status,
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"head": None, "clean": None}


def release_witness(pistis):
    manifest_path = pistis / "ios/PistisApp/pistis-ios-release.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        project = pistis / manifest["xcode_project_path"]
        plist = pistis / manifest["info_plist_path"]
        return {
            "identity": manifest["product_id"] if manifest["product_id"] == "pistis-ios" else None,
            "version": manifest["version"],
            "local_witness_matches": (
                hashlib.sha256(project.read_bytes()).hexdigest() == manifest["xcode_project_sha256"]
                and hashlib.sha256(plist.read_bytes()).hexdigest() == manifest["info_plist_sha256"]
            ),
        }
    except (OSError, ValueError, KeyError, TypeError):
        return {"identity": None, "version": None, "local_witness_matches": False}


def observation(recipe=None):
    return {
        "schema": "pistis.internal-ios-regression.preflight.v1",
        "source_checkouts": {
            "pistis": git_observation(REPOSITORY),
            "kanon": git_observation(REPOSITORY.parent / "kanon"),
        },
        "ios_manifest": release_witness(REPOSITORY),
        "dependency_policy": dependency_policy(REPOSITORY),
        "source_inputs": integrated_source_inputs(REPOSITORY, recipe),
        "local_toolchain": {
            "os": platform.system().lower(),
            "swift": swift_toolchain(),
            "cargo_available": shutil.which("cargo") is not None,
            "native_xcode_available": shutil.which("xcodebuild") is not None,
        },
        "service_evidence": {
            "monas": "not_observed",
            "product": "not_observed",
            "site_root": "not_observed",
            "site_x509": "not_observed",
            "app_attest": "not_observed",
        },
        "kanon_lockset": "not_evaluated",
        "package_installation_runtime_acceptance": "unknown",
        "physical_iphone_evidence": "not_observed",
        "qualifies_release": False,
    }


def read_combined_recipe(path):
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != COMBINED_RECIPE_SHA256:
        raise ValueError("Combined recipe digest mismatch")
    return json.loads(raw), digest


def verify_working_tree(checkout, revision):
    """Verify committed blob bytes independently of Git index status flags."""
    checkout = checkout.resolve(strict=True)
    git = ["git", "-C", str(checkout)]
    tree = subprocess.check_output([*git, "rev-parse", f"{revision}^{{tree}}"],
                                   text=True, timeout=5).strip()
    entries = subprocess.check_output([*git, "ls-tree", "-rz", revision], timeout=5)
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, kind, blob = header.split()
        relative = os.fsdecode(name)
        path = checkout / relative
        details = path.lstat()
        if (kind != b"blob" or mode not in (b"100644", b"100755")
                or not stat.S_ISREG(details.st_mode) or path.resolve(strict=True) != path
                or bool(details.st_mode & stat.S_IXUSR) != (mode == b"100755")):
            raise ValueError(f"Source file mode or location differs: {relative}")
        contents = path.read_bytes()
        object_bytes = b"blob " + str(len(contents)).encode() + b"\0" + contents
        if hashlib.sha1(object_bytes, usedforsecurity=False).hexdigest().encode() != blob:
            raise ValueError(f"Source file bytes differ: {relative}")
    return tree


def combined_observation(ios_checkout):
    recipe, digest = read_combined_recipe(HERE / "recipe.int07-p549.json")
    selection = recipe["selected_sources_for_review"]
    rust = selection["rust"]
    ios = selection["ios"]
    rust_state = git_observation(REPOSITORY, include_untracked=True)
    if rust_state["clean"] is not True:
        raise ValueError("Combined Rust source checkout must be clean")
    git = ["git", "-C", str(REPOSITORY)]
    if subprocess.run(
        [*git, "merge-base", "--is-ancestor", rust["revision"], rust_state["head"]],
        check=False, timeout=5,
    ).returncode != 0:
        raise ValueError("Unexpected combined Rust source ancestry")
    delta = subprocess.check_output(
        [*git, "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
         rust["revision"], rust_state["head"], "--"],
        timeout=5,
    )
    if set(delta.decode().rstrip("\0").split("\0")) != COMBINED_WIRING_PATHS:
        raise ValueError("Unexpected combined Rust source delta")
    if hashlib.sha256((REPOSITORY / "Cargo.lock").read_bytes()).hexdigest() != rust["cargo_lock_sha256"]:
        raise ValueError("Unexpected combined Rust lock")
    ios_state = git_observation(ios_checkout, include_untracked=True)
    if ios_state != {"head": ios["revision"], "clean": True}:
        raise ValueError("Unexpected combined iOS source checkout")
    manifest = ios_checkout / "ios/PistisApp/pistis-ios-release.json"
    if hashlib.sha256(manifest.read_bytes()).hexdigest() != ios["release_manifest_sha256"]:
        raise ValueError("Unexpected combined iOS release manifest")
    if not integrated_source_inputs(ios_checkout, recipe)["matches_pinned_integrated_source"]:
        raise ValueError("Unexpected combined iOS source inputs")
    rust_tree = verify_working_tree(REPOSITORY, rust_state["head"])
    ios_tree = verify_working_tree(ios_checkout, ios_state["head"])
    if ios_tree != ios["tree"]:
        raise ValueError("Unexpected combined iOS source tree")
    report = observation(recipe)
    if not (report["ios_manifest"]["local_witness_matches"]
            and report["source_inputs"]["matches_pinned_integrated_source"]
            and report["dependency_policy"]["matches_approved_coverage_only_policy"]
            and not report["qualifies_release"]):
        raise ValueError("Combined source preflight rejected")
    if git_observation(REPOSITORY, include_untracked=True) != rust_state:
        raise ValueError("Combined Rust source checkout changed during preflight")
    if git_observation(ios_checkout, include_untracked=True) != ios_state:
        raise ValueError("Combined iOS source checkout changed during preflight")
    report["combined_source"] = {
        "rust_execution": {"revision": rust_state["head"], "tree": rust_tree},
        "ios": {"revision": ios_state["head"], "tree": ios_tree},
    }
    report["simulator_recipe_sha256"] = digest
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--combined-ios-checkout", type=Path)
    args = parser.parse_args()
    try:
        report = (combined_observation(args.combined_ios_checkout)
                  if args.combined_ios_checkout is not None else observation())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(65, f"{error}\n")
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
